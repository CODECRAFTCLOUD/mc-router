package nethernet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/itzg/mc-router/lobby"
	"github.com/pires/go-proxyproto"
	"github.com/sirupsen/logrus"
)

const (
	// forwardTimeout bounds the backend's answer; the client waits 30 s in all,
	// of which the wake hold takes 25.
	forwardTimeout = 5 * time.Second
	writeTimeout   = 5 * time.Second
	pollEvery      = 500 * time.Millisecond
	maxHeaderBytes = 64 << 10
	maxTLSRecord   = 16 << 10 // a ClientHello is read as one TLS record
	// maxAnswerForwards bounds the forwards of one offer while BDS's answer has
	// no candidate at the pod address (the first included).
	maxAnswerForwards = 5
	// minRetryForward is the least time a retry forward must have before the
	// join's WakeHold ends; with less, the join stops retrying.
	minRetryForward = time.Second
)

// tlsHandshakeFailure is the fatal handshake_failure alert BDS sends to a TLS
// ClientHello, the one refusal clients were measured to fall back from.
var tlsHandshakeFailure = []byte{0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x28}

// maxNetworkID bounds the NetworkID in POST /v1/join/{id}, in bytes.
const maxNetworkID = 128

// joinID returns the NetworkID of a POST /v1/join/{id}, from the decoded path:
// one non-empty path segment, otherwise opaque. Mojang's NetherNet guide (§9)
// says its format may change (to a GUID, for one), so only what would make it
// more than one segment, or unsafe in a URL or a log line, is refused.
func joinID(path string) (string, bool) {
	id, ok := strings.CutPrefix(path, "/v1/join/")
	if !ok || id == "" || len(id) > maxNetworkID || id == "." || id == ".." || strings.Contains(id, "/") {
		return "", false
	}
	for _, r := range id {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", false
		}
	}
	return id, true
}

// freshNetworkID returns a random NetworkID for a re-forwarded offer: a decimal
// uint64 in [1, 2^63). BDS keys a join attempt by NetworkID, and when the first,
// unanswered attempt times out it closes the connection by that ID, the live one
// (prod, 2026-10-15). BDS 1.26.52 accepts digits only (a GUID is a 400), and the
// offer's a=identity signs only the fingerprint, not the ID.
func freshNetworkID() string {
	var b [8]byte
	for {
		_, _ = rand.Read(b[:]) // never fails: crypto/rand crashes the program instead
		if n := binary.BigEndian.Uint64(b[:]) >> 1; n != 0 {
			return strconv.FormatUint(n, 10)
		}
	}
}

// SignalOptions configure the NetherNet signaling server (spec §6.3-§6.7).
type SignalOptions struct {
	Routes     *RouteTable
	Relay      *Relay
	Waker      Waker
	PublicAddr netip.AddrPort // the one candidate every answer advertises
	TLSCert    *tls.Certificate
	// GetCertificate, when set, is used instead of TLSCert, so the binary can
	// serve a renewed certificate without a restart (Ruling R29).
	GetCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	TLSDomains     []string // TLS is served for an SNI under one of these that the certificate covers
	// SignalPort is the main listener's port. Only there is a PROXY v2 header
	// read, and only from a TrustedProxies peer; every other port is a legacy
	// listener, whose source is the relay (spec §6.1).
	SignalPort     int
	TrustedProxies []netip.Prefix
	WakeHold       time.Duration // from the accept, Verify included
	ProbeTimeout   time.Duration // the readiness dial
	MaxBody        int64
	RequestTimeout time.Duration // PROXY header, TLS handshake and the whole request, from the accept
	// PerIPRate (bursts to 4x) applies to a player's own address only; GlobalRate
	// (bursts to 2x) to every connection on the signal port. LegacyRate (bursts
	// to 2x) is the legacy listeners' own bucket, so a flood on a pool port never
	// refuses a signal-port join (review I-1); they have no per-IP tier, their
	// source being the relay. Per second; 0 disables a tier.
	PerIPRate, GlobalRate, LegacyRate int
	// Ruling R34: one verified player makes at most WakesPerPlayer wake calls
	// per rolling WakeWindow on this replica. Every call counts except a clear
	// not-woken answer and a dial failure (Rulings C-1, C-6); a lifted
	// identity assertion can wake, never join.
	WakesPerPlayer int
	WakeWindow     time.Duration
	// Ruling M-5: how long the API's booting or refused answer for a legacy
	// port is reused instead of calling the API again, which bounds the calls
	// one lifted assertion can cause.
	WakeBackoff time.Duration
	Identity    *IdentityVerifier
	Metrics     *Metrics
	// Bot counts joins for bot-join detection, checks them under attack and
	// shadow-checks joins to awake servers; nil = off, joins as before.
	Bot *BotJoin
	// Lobby routes joins to the waiting lobby (lobbyjoin.go); nil = off.
	Lobby *LobbyHooks
}

// SignalServer answers NetherNet signaling: the server-list card (GET) and the
// join offer (POST), waking an asleep server for a verified player only.
type SignalServer struct {
	o       SignalOptions
	getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error) // nil: TLS is never served
	limiter *connRateLimiter                                     // the signal port
	legacy  *connRateLimiter                                     // every legacy listener
	wakes   *wakeLimiter
	backoff wakeBackoffCache
	// markerExempts allows one detector-exempt join per player and server per
	// markerExemptWindow (markerHeld).
	markerExempts *wakeLimiter
	hc            *http.Client
	now           func() time.Time // for the rate limits; tests freeze it
	// answerRetry is the wait before the offer is forwarded again when the
	// answer has no candidate at the pod address; tests shorten it.
	answerRetry time.Duration
	// lastCards holds, per ServerID, the protocol and version pair of the last
	// valid card forwarded from that server's own BDS: its asleep card's
	// fallback. Kept within the route count by rememberCard.
	lastCardsMu sync.Mutex
	lastCards   map[string]cardVersion
	// The identity-refusal line: at most one per refusalLogEvery, carrying how
	// many it held back (identityRefused).
	refusalMu         sync.Mutex
	refusalLastLog    time.Time
	refusalSuppressed int
}

// refusalLogEvery samples the identity-refusal line as the limiter samples its
// own (globalLogEvery), so a flood of forged joins cannot make the log the
// bottleneck. The refusal counter stays exact.
const refusalLogEvery = time.Second

// identityRefused counts a Verify refusal by reason and logs msg at info, at
// most once per refusalLogEvery on this server, with the lines held back.
func (s *SignalServer) identityRefused(err error, serverID, msg string) {
	reason := refusalReason(err)
	s.o.Metrics.identityRefused(reason)
	now := s.now()
	s.refusalMu.Lock()
	if now.Sub(s.refusalLastLog) < refusalLogEvery {
		s.refusalSuppressed++
		s.refusalMu.Unlock()
		return
	}
	suppressed := s.refusalSuppressed
	s.refusalSuppressed, s.refusalLastLog = 0, now
	s.refusalMu.Unlock()
	logrus.WithError(err).WithFields(logrus.Fields{"serverId": serverID, "reason": reason, "suppressed": suppressed}).Info(msg)
}

// cardVersion is the protocol and version pair an asleep card carries.
type cardVersion struct {
	Protocol *int   `json:"protocol"`
	Version  string `json:"version"`
}

const maxCardVersion = 32 // bytes

// ok: both present, protocol a non-negative int32, version at most 32 bytes.
func (v cardVersion) ok() bool {
	return v.Protocol != nil && *v.Protocol >= 0 && *v.Protocol <= math.MaxInt32 &&
		v.Version != "" && len(v.Version) <= maxCardVersion
}

// queryCardVersion reads ?protocol=&version= as 26.70+ clients send them. The
// query is untrusted: callers use it only when ok().
func queryCardVersion(q url.Values) cardVersion {
	v := cardVersion{Version: q.Get("version")}
	if p, err := strconv.ParseInt(q.Get("protocol"), 10, 32); err == nil {
		n := int(p)
		v.Protocol = &n
	}
	return v
}

// rememberCard stores serverID's pair. When the map outgrows the route count,
// servers that no longer have a route are dropped.
func (s *SignalServer) rememberCard(serverID string, v cardVersion) {
	s.lastCardsMu.Lock()
	defer s.lastCardsMu.Unlock()
	if s.lastCards == nil {
		s.lastCards = map[string]cardVersion{}
	}
	s.lastCards[serverID] = v
	if len(s.lastCards) > s.o.Routes.count() {
		for id := range s.lastCards {
			if !s.o.Routes.hasServer(id) {
				delete(s.lastCards, id)
			}
		}
	}
}

func (s *SignalServer) rememberedCard(serverID string) cardVersion {
	s.lastCardsMu.Lock()
	defer s.lastCardsMu.Unlock()
	return s.lastCards[serverID]
}

func NewSignalServer(o SignalOptions) *SignalServer {
	s := &SignalServer{o: o, limiter: newConnRateLimiter(o.GlobalRate, o.PerIPRate), legacy: newConnRateLimiter(o.LegacyRate, 0),
		wakes: newWakeLimiter(o.WakesPerPlayer, o.WakeWindow), markerExempts: newWakeLimiter(1, markerExemptWindow), backoff: wakeBackoffCache{ttl: o.WakeBackoff, byPort: map[int]cachedWake{}}, now: time.Now, answerRetry: time.Second}
	s.getCert = o.GetCertificate
	if s.getCert == nil && o.TLSCert != nil {
		s.getCert = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return o.TLSCert, nil }
	}
	s.hc = &http.Client{ // plain HTTP to the backend: never a PROXY header, never an env proxy
		Transport:     &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: maxHeaderBytes},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return s
}

// join is one signaling connection.
type join struct {
	s         *SignalServer
	conn      net.Conn      // deadlines
	rw        io.ReadWriter // plain or TLS
	localPort int
	start     time.Time
	src       netip.Addr
	trusted   bool   // src is the player's own address (Ruling R36)
	transport string // "tls" or "http", the metric label (spec §6.9); "" until the first byte is read
	// unverified: under a bot attack, let through without signing keys (Ruling 6)
	unverified bool
	// who and whoErr are Verify's answer for this join, once verified (verify).
	verified   bool
	who        Identity
	whoErr     error
	lobbyTried bool // toLobby ran for this join
}

// ServeConn handles one connection accepted on localPort and closes it: one
// request, one response, as BDS does.
func (s *SignalServer) ServeConn(ctx context.Context, conn net.Conn, localPort int) {
	j := &join{s: s, localPort: localPort, start: time.Now()}
	defer conn.Close()
	_ = conn.SetDeadline(j.start.Add(s.o.RequestTimeout))
	j.conn, j.src, j.trusted = s.source(conn, localPort)
	perIP := netip.Addr{} // the relay's address is shared by every player behind it
	if j.trusted {
		perIP = j.src
	}
	limiter := s.limiter
	if localPort != s.o.SignalPort {
		limiter = s.legacy
	}
	if ok, scope, logIt, suppressed := limiter.allow(perIP, s.now()); !ok {
		s.o.Metrics.signal("", "rate_limited") // TLS or HTTP not read yet (a trusted proxy's PROXY header may have been): the transport is unknown
		if logIt {
			fields := logrus.Fields{"scope": scope, "ip": perIP, "legacy": limiter == s.legacy}
			if scope == "global" {
				fields["suppressed"] = suppressed
			}
			logrus.WithFields(fields).Warn("nethernet: signaling rate limited")
		}
		return
	}

	br := bufio.NewReaderSize(j.conn, 5+maxTLSRecord)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	j.rw = struct {
		io.Reader
		io.Writer
	}{br, j.conn}
	j.transport = "http"
	if first[0] == 0x16 {
		j.transport = "tls"
		tc, ok := s.terminateTLS(ctx, j.conn, br)
		if !ok {
			return
		}
		defer tc.Close()
		j.rw = tc
	}
	j.serve(ctx)
}

// source finds who is signaling. On a legacy listener it is the relay; on the
// signal port it is the PROXY v2 source when a trusted proxy sent a header,
// the peer itself when the peer is not a trusted proxy (a direct client, whose
// header, if any, is never read), and untrusted when a trusted proxy sent none.
func (s *SignalServer) source(conn net.Conn, localPort int) (net.Conn, netip.Addr, bool) {
	var peer netip.Addr
	if ap, err := netip.ParseAddrPort(conn.RemoteAddr().String()); err == nil {
		peer = ap.Addr().Unmap()
	}
	if localPort != s.o.SignalPort {
		return conn, peer, false
	}
	if !slices.ContainsFunc(s.o.TrustedProxies, func(p netip.Prefix) bool { return p.Contains(peer) }) {
		return conn, peer, peer.IsValid()
	}
	// No header timeout of its own: conn's deadline (RequestTimeout) bounds it.
	pc := proxyproto.NewConn(conn, proxyproto.WithPolicy(proxyproto.USE), proxyproto.SetReadHeaderTimeout(0))
	if h := pc.ProxyHeader(); h != nil {
		if a, ok := h.SourceAddr.(*net.TCPAddr); ok {
			if ip, ok := netip.AddrFromSlice(a.IP); ok && !ip.IsUnspecified() {
				return pc, ip.Unmap(), true
			}
		}
	}
	return pc, peer, false
}

// terminateTLS reads the ClientHello record and serves TLS when its SNI is one
// of ours; otherwise it sends BDS's handshake_failure alert. The caller closes.
func (s *SignalServer) terminateTLS(ctx context.Context, conn net.Conn, br *bufio.Reader) (*tls.Conn, bool) {
	hdr, err := br.Peek(5)
	if err != nil {
		return nil, false
	}
	sni := ""
	if n := int(binary.BigEndian.Uint16(hdr[3:5])); n <= maxTLSRecord {
		rec, err := br.Peek(5 + n) // the record may span segments
		if err != nil {
			return nil, false
		}
		sni = clientHelloSNI(rec)
	}
	cert := s.certFor(sni)
	if cert == nil {
		s.o.Metrics.tlsHandshake("refused_sni")
		s.o.Metrics.signal("tls", "tls_refused")
		_, _ = conn.Write(tlsHandshakeFailure)
		return nil, false
	}
	// The pair just checked is the pair served, even if the loader swaps it now.
	tc := tls.Server(bufferedConn{Conn: conn, r: br}, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*cert}})
	if err := tc.HandshakeContext(ctx); err != nil {
		s.o.Metrics.tlsHandshake("failed")
		logrus.WithError(err).Debug("nethernet: TLS handshake failed")
		return nil, false
	}
	s.o.Metrics.tlsHandshake("ok")
	return tc, true
}

// certFor returns the certificate to serve for sni, or nil when TLS must be
// refused: the name must be under one of TLSDomains and covered by the leaf
// the loader serves now (spec §6.3: never a certificate whose name does not
// match), so the certificate stays the source of truth across renewals.
func (s *SignalServer) certFor(sni string) *tls.Certificate {
	sni = strings.TrimSuffix(strings.ToLower(sni), ".")
	if s.getCert == nil || !s.ownsSNI(sni) {
		return nil
	}
	cert, err := s.getCert(&tls.ClientHelloInfo{ServerName: sni})
	if err != nil || cert == nil || len(cert.Certificate) == 0 {
		return nil
	}
	leaf := cert.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return nil
		}
	}
	if leaf.VerifyHostname(sni) != nil {
		return nil
	}
	return cert
}

func (s *SignalServer) ownsSNI(sni string) bool {
	if sni == "" {
		return false
	}
	for _, d := range s.o.TLSDomains {
		d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if d != "" && (sni == d || strings.HasSuffix(sni, "."+d)) {
			return true
		}
	}
	return false
}

var errSniffed = errors.New("sniffed")

// clientHelloSNI lets crypto/tls parse one ClientHello record and returns its
// server name ("" when it has none or does not parse).
func clientHelloSNI(record []byte) string {
	sni := ""
	_ = tls.Server(sniffConn{bytes.NewReader(record)}, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			sni = h.ServerName
			return nil, errSniffed
		},
	}).Handshake()
	return sni
}

// sniffConn feeds a recorded ClientHello to crypto/tls and discards its writes.
type sniffConn struct{ r io.Reader }

func (c sniffConn) Read(p []byte) (int, error)     { return c.r.Read(p) }
func (sniffConn) Write([]byte) (int, error)        { return 0, io.ErrClosedPipe }
func (sniffConn) Close() error                     { return nil }
func (sniffConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (sniffConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (sniffConn) SetDeadline(time.Time) error      { return nil }
func (sniffConn) SetReadDeadline(time.Time) error  { return nil }
func (sniffConn) SetWriteDeadline(time.Time) error { return nil }

// bufferedConn reads what was peeked before it reads the connection.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (j *join) serve(ctx context.Context) {
	s := j.s
	req, err := http.ReadRequest(bufio.NewReader(io.LimitReader(j.rw, maxHeaderBytes+s.o.MaxBody)))
	if err != nil {
		s.o.Metrics.signal(j.transport, "bad_request")
		return
	}
	if req.ContentLength > s.o.MaxBody {
		j.reply(http.StatusRequestEntityTooLarge, nil, nil, "too_large")
		return
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, s.o.MaxBody+1))
	if err != nil {
		s.o.Metrics.signal(j.transport, "bad_request")
		return
	}
	if int64(len(body)) > s.o.MaxBody {
		j.reply(http.StatusRequestEntityTooLarge, nil, nil, "too_large")
		return
	}
	get := req.Method == http.MethodGet && req.URL.Path == "/v1/join"
	_, post := joinID(req.URL.Path)
	if !get && (req.Method != http.MethodPost || !post) {
		j.reply(http.StatusNotFound, nil, nil, "not_found")
		return
	}
	b, ok := s.route(req.Host, j.localPort)
	if !ok {
		j.reply(http.StatusNotFound, nil, nil, "not_found")
		return
	}

	// From here the request's context ends when the client hangs up (net/http
	// does the same), so a join the player gave up on never wakes a server.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	_ = j.conn.SetReadDeadline(time.Time{})
	go func() {
		var buf [1]byte
		for {
			if _, err := j.rw.Read(buf[:]); err != nil {
				cancel()
				return
			}
		}
	}()

	if get {
		j.card(ctx, req, b)
		return
	}
	// The lobbies spec's Bedrock table, first match wins; a lobby route that
	// fails a condition goes on down the table as today.
	lobbyName := b.LobbyHost != "" && normalizeHost(req.Host) == b.LobbyHost
	held := j.markerHeld(ctx, body, b)
	checked, ok := j.botAttempt(ctx, body, b, j.uncounted(held, b))
	if !ok {
		return
	}
	// A lobby-name arrival is exempt from the failure memory (ruling M14): the
	// lobby's own send-back and drain target the lobby name.
	if lobbyName && lobby.DecideBedrock(lobby.BedrockJoin{Annotation: b.WaitingLobby, LobbyName: true}) == lobby.Waiting &&
		j.toLobby(ctx, req, body, b, true) {
		if b.WaitingLobby == "on" {
			go s.wakeBehind(b, j.who)
		}
		return
	}
	ready := s.ready(ctx, b)
	if lobby.DecideBedrock(lobby.BedrockJoin{Annotation: b.WaitingLobby, Ready: ready}) == lobby.Waiting &&
		j.toLobby(ctx, req, body, b, held) { // maintenance: no wake call
		return
	}
	if !ready {
		if _, outcome, ok := j.wake(ctx, req, body, b); !ok {
			if outcome == holdTimeout {
				if lobby.DecideBedrock(lobby.BedrockJoin{Annotation: b.WaitingLobby, HoldOutcome: holdTimeout}) == lobby.Waiting &&
					j.toLobby(ctx, req, body, b, held) {
					return
				}
				j.reply(http.StatusServiceUnavailable, nil, nil, "unavailable")
			}
			return
		}
		checked, j.unverified = true, false // the wake path verified the player
	}
	// Legacy joins are never shadowed: they reach any router pod while their UDP
	// binds on the active one, so their bound label would be wrong (review I1(a)).
	shadow := !checked && s.o.Bot != nil && s.o.Identity != nil && j.localPort == s.o.SignalPort
	j.answer(ctx, req, body, shadow)
}

func (s *SignalServer) route(host string, localPort int) (Backend, bool) {
	if b, ok := s.o.Routes.ByHost(host); ok {
		return b, true
	}
	return s.o.Routes.ByLegacyPort(localPort)
}

// ready: an asleep server has no ready pod, and a pod counts only once its
// signaling port accepts a connection (BDS has no readiness probe).
func (s *SignalServer) ready(ctx context.Context, b Backend) bool {
	return len(b.PodIPs) > 0 && Ready(ctx, b.Addr, s.o.ProbeTimeout)
}

// card forwards the server-list request to an awake server, or answers the
// asleep card itself. It never wakes anything.
func (j *join) card(ctx context.Context, req *http.Request, b Backend) {
	j.s.countCardProtocol(req)
	if j.s.ready(ctx, b) {
		resp, body, err := j.s.forward(ctx, b, req, "", nil)
		if err != nil {
			logrus.WithError(err).WithField("serverId", b.ServerID).Debug("nethernet: card forward failed")
			j.reply(http.StatusBadGateway, nil, nil, "bad_gateway")
			return
		}
		var bds cardVersion
		if resp.StatusCode/100 == 2 && json.Unmarshal(body, &bds) == nil && bds.ok() && b.ServerID != "" {
			j.s.rememberCard(b.ServerID, bds)
		}
		j.reply(resp.StatusCode, resp.Header, body, "forwarded")
		return
	}
	// The pair comes whole from one source: the client's query, else this
	// server's remembered BDS card, else it is left out.
	v, source := queryCardVersion(req.URL.Query()), "query"
	if !v.ok() {
		v, source = j.s.rememberedCard(b.ServerID), "remembered"
		if !v.ok() {
			v, source = cardVersion{}, "none"
		}
	}
	j.s.o.Metrics.asleepCard(source)
	// The seven fields of Mojang's NetherNet Onboarding Guide §4, in its order;
	// gameType 0 is Survival.
	card, _ := json.Marshal(struct {
		Name       string `json:"name"`
		Protocol   *int   `json:"protocol,omitempty"`
		Version    string `json:"version,omitempty"`
		Level      string `json:"level"`
		Players    int    `json:"players"`
		MaxPlayers int    `json:"maxPlayers"`
		GameType   int    `json:"gameType"`
	}{b.AsleepMOTD, v.Protocol, v.Version, "", 0, 0, 0})
	j.reply(http.StatusOK, http.Header{"Content-Type": {"application/json"}}, card, "asleep_card")
}

// holdTimeout is wake's outcome when the API answered woken or booting and the
// server was not ready when the hold ended.
const holdTimeout = "timeout"

// countCardProtocol counts a server-list GET whose ?protocol= is valid by
// whether it is above Geyser's newest supported protocol, for the Geyser
// update alert only: no protocol is kept per join (R5-m2).
func (s *SignalServer) countCardProtocol(req *http.Request) {
	v := queryCardVersion(req.URL.Query())
	if v.Protocol == nil || *v.Protocol < 0 {
		return
	}
	newest := 0
	if s.o.Lobby != nil {
		newest = s.o.Lobby.Settings().GeyserNewestProtocol
	}
	switch {
	case newest == 0:
		s.o.Metrics.cardProtocol("unknown")
	case *v.Protocol > newest:
		s.o.Metrics.cardProtocol("true")
	default:
		s.o.Metrics.cardProtocol("false")
	}
}

// wake verifies the player, wakes the server through the API and holds the
// join until the server is ready, all within WakeHold of the accept. When it
// returns false it has answered the client itself, except on holdTimeout,
// which it counts and leaves to the caller (the waiting lobby, else 503). A
// hold that runs out before the API's answer (the "timeout" outcome label
// too) is answered here and returns "", so the caller never answers twice.
func (j *join) wake(ctx context.Context, req *http.Request, offer []byte, b Backend) (Backend, string, bool) {
	s := j.s
	hold, cancel := context.WithDeadline(ctx, j.start.Add(s.o.WakeHold))
	defer cancel()
	refuse := func(status int, outcome string) (Backend, string, bool) {
		s.o.Metrics.wakeHold(outcome)
		result := "unavailable"
		if status == http.StatusForbidden {
			result = "forbidden"
		}
		j.reply(status, nil, nil, result)
		return Backend{}, "", false // answered: never holdTimeout, whatever the outcome label
	}
	if b.LegacyPort <= 0 { // the wake API is keyed by the pool port
		return refuse(http.StatusServiceUnavailable, "no_legacy_port")
	}
	if s.o.Identity == nil {
		return refuse(http.StatusForbidden, "identity_rejected")
	}
	// Verify runs on the hold's clock (verify), and the hold is checked again after it.
	who, err := j.verify(ctx, offer)
	if err != nil {
		s.identityRefused(err, b.ServerID, "nethernet: join refused before wake")
		return refuse(http.StatusForbidden, "identity_rejected")
	}
	if ctx.Err() != nil {
		return refuse(http.StatusServiceUnavailable, "cancelled")
	}
	if hold.Err() != nil {
		return refuse(http.StatusServiceUnavailable, "timeout")
	}
	res, cached, limited, err := s.callWake(hold, b, who)
	if limited {
		logrus.WithFields(logrus.Fields{"serverId": b.ServerID, "xuid": who.XUID}).Warn("nethernet: player wake limit reached")
		return refuse(http.StatusServiceUnavailable, "player_limit")
	}
	if err != nil && ctx.Err() != nil { // the player hung up during the API call
		return refuse(http.StatusServiceUnavailable, "cancelled")
	}
	if err != nil && hold.Err() != nil { // the hold ran out during the API call
		return refuse(http.StatusServiceUnavailable, "timeout")
	}
	if err != nil || !res.Woken && !res.Booting {
		logrus.WithError(err).WithFields(logrus.Fields{"serverId": b.ServerID, "message": res.Message, "cached": cached}).Info("nethernet: wake refused")
		return refuse(http.StatusServiceUnavailable, "refused")
	}
	logrus.WithFields(logrus.Fields{"serverId": b.ServerID, "woken": res.Woken, "gamertag": who.Gamertag}).
		Info("nethernet: holding a join while the server boots")
	tick := time.NewTicker(pollEvery)
	defer tick.Stop()
	for {
		if fresh, ok := s.route(req.Host, j.localPort); ok && s.ready(hold, fresh) {
			s.o.Metrics.wakeHold("ready")
			return fresh, "ready", true
		}
		select {
		case <-hold.Done():
			if ctx.Err() != nil { // the player hung up, not a slow boot
				return refuse(http.StatusServiceUnavailable, "cancelled")
			}
			s.o.Metrics.wakeHold(holdTimeout)
			return Backend{}, holdTimeout, false
		case <-tick.C:
		}
	}
}

// callWake asks the API to wake b for who, unless the port's backoff cache
// holds a recent answer. limited: the player's wake limit was reached and the
// API was not asked.
func (s *SignalServer) callWake(ctx context.Context, b Backend, who Identity) (res WakeResult, cached, limited bool, err error) {
	if res, cached = s.backoff.get(b.LegacyPort, s.now()); cached {
		return res, true, false, nil
	}
	at, ok := s.wakes.reserve(who.XUID, s.now())
	if !ok {
		return WakeResult{}, false, true, nil
	}
	res, err = s.o.Waker.Wake(ctx, b.LegacyPort, who)
	// Only a clear answer (not woken) hands the wake back and is cached. On
	// another failure (timeout, non-200, a hang-up) the API may still have
	// woken the server, so the wake stays counted (Ruling C-1) and the next
	// join asks again. A dial failure never reached the API, so it hands the
	// wake back but caches nothing (Ruling C-6).
	if err == nil && !res.Woken {
		s.wakes.release(who.XUID, at)
		s.backoff.put(b.LegacyPort, cachedWake{at: s.now(), res: res})
	} else if wakeNotSent(err) {
		s.wakes.release(who.XUID, at)
	}
	return res, false, false, err
}

// answer forwards the offer, registers the session with the relay and returns
// the answer rewritten to the one public candidate. Any failure after the
// forward is a 502: the unrewritten answer never leaves the router.
//
// A BDS that has just started opens its signaling port before its NetherNet
// transport can name its own pod address, so an answer without a candidate at
// the pod is retried: the same offer is forwarded again answerRetry later, under
// a fresh NetworkID (BDS would close the live connection by a reused one), at
// most maxAnswerForwards times in all, and only while the join is within
// WakeHold of the accept and the client is still there. BDS keeps every
// attempt; the abandoned ones time out under IDs the live connection does not use.
// With shadow, the registered session gets a stage-1 shadow identity check off
// the join's path.
func (j *join) answer(ctx context.Context, req *http.Request, offer []byte, shadow bool) {
	s := j.s
	fail := func(b Backend, why string, err error) {
		logrus.WithError(err).WithField("serverId", b.ServerID).Warn("nethernet: answer refused: " + why)
		j.reply(http.StatusBadGateway, nil, nil, "bad_gateway")
	}
	off, err := ParseSDP(string(offer)) // an offer the router can never register is never forwarded
	if err != nil {
		b, _ := s.route(req.Host, j.localPort) // for the log's serverId only
		// Debug: any anonymous caller can send one, as often as the rate limits allow.
		logrus.WithError(err).WithField("serverId", b.ServerID).Debug("nethernet: answer refused: offer")
		j.reply(http.StatusBadGateway, nil, nil, "bad_gateway")
		return
	}
	retry, cancel := context.WithDeadline(ctx, j.start.Add(s.o.WakeHold))
	defer cancel()
	var (
		b        Backend // the Service that gave the last answer
		resp     *http.Response
		answer   []byte
		ans      SDPInfo
		target   netip.AddrPort
		forwards int
		// the last answer that named no pod, and the Service that gave it
		noPodB   Backend
		noPodAns SDPInfo
	)
	// exhausted ends a join on its last no-pod answer, whatever ended the
	// retries (last): the metric, that answer's candidate IPs next to its
	// Service's pod IPs, and a 502.
	exhausted := func(last string) {
		if ctx.Err() != nil { // the player hung up: never a retry outcome, never a backend failure
			logrus.WithFields(logrus.Fields{"serverId": noPodB.ServerID, "forwards": forwards}).Debug("nethernet: client hung up while the answer was retried")
			j.reply(http.StatusBadGateway, nil, nil, "bad_gateway")
			return
		}
		if forwards > 1 { // only a re-forwarded join is a retry outcome
			s.o.Metrics.answerRetry("exhausted")
		}
		cands := make([]netip.Addr, 0, len(noPodAns.Candidates)) // IPs only: no ports, no ufrag
		for _, c := range noPodAns.Candidates {
			cands = append(cands, c.Addr.Addr())
		}
		fail(noPodB, "no candidate at the pod address",
			fmt.Errorf("pods %v, answer candidates %v, forwards %d, last %s", noPodB.PodIPs, cands, forwards, last))
	}
	for forwards = 1; ; forwards++ {
		cur, ok := s.route(req.Host, j.localPort) // re-read each time: the route may have moved
		if !ok {
			j.reply(http.StatusBadGateway, nil, nil, "bad_gateway")
			return
		}
		fctx, id := ctx, "" // the first forward keeps its own timeout and the client's NetworkID
		if forwards > 1 {
			fctx, id = retry, freshNetworkID() // never the first attempt's ID: see freshNetworkID
		}
		resp, answer, err = s.forward(fctx, cur, req, id, offer)
		if err != nil {
			logrus.WithError(err).WithFields(logrus.Fields{"serverId": cur.ServerID, "forwards": forwards}).Debug("nethernet: offer forward failed")
			// A retry that fails for any reason (the join's deadline, its own
			// forwardTimeout, a dropped connection) ends on the last no-pod answer.
			if forwards > 1 && ctx.Err() == nil {
				exhausted("forward error")
				return
			}
			j.reply(http.StatusBadGateway, nil, nil, "bad_gateway")
			return
		}
		b = cur
		if resp.StatusCode < 200 || resp.StatusCode > 299 { // BDS's own refusal: its status, never its body
			if forwards > 1 { // a retry's refusal (of a duplicate offer, say) is the retry's outcome
				exhausted(fmt.Sprintf("status %d", resp.StatusCode))
				return
			}
			j.reply(resp.StatusCode, nil, nil, "backend_status")
			return
		}
		parsed, err := ParseSDP(string(answer)) // never into ans: exhausted reports the last no-pod answer
		if err != nil {
			if forwards > 1 {
				exhausted("unparseable answer")
				return
			}
			fail(b, "answer", err)
			return
		}
		ans = parsed
		// PodIPs as of the answer, but only of the Service that answered: a route
		// that moved to another Service meanwhile must not lend it its pods.
		if fresh, ok := s.route(req.Host, j.localPort); ok && fresh.Addr == b.Addr {
			b = fresh
		}
		target = netip.AddrPort{}
		for _, ip := range b.PodIPs { // R25: the relay target is the backend's own pod, whatever the answer says
			if t, err := PickRelayTarget(ans.Candidates, ip); err == nil {
				target = t
				break
			}
		}
		if target.IsValid() {
			break
		}
		noPodB, noPodAns = b, ans
		if forwards == maxAnswerForwards || !s.waitToRetry(retry) {
			exhausted("no pod")
			return
		}
	}
	rewritten, err := RewriteAnswer(string(answer), s.o.PublicAddr)
	if err != nil {
		fail(b, "rewrite", err)
		return
	}
	pair := ans.IceUfrag + ":" + off.IceUfrag
	err = s.o.Relay.Register(ctx, pair, Session{
		ServerID: b.ServerID, Target: target, IcePwd: ans.IcePwd, SignalIP: j.src, SignalIPTrusted: j.trusted,
	})
	if errors.Is(err, ErrSessionCap) {
		j.reply(http.StatusServiceUnavailable, nil, nil, "session_cap")
		return
	}
	if err != nil {
		fail(b, "register", err)
		return
	}
	if forwards > 1 { // recovered only once the session the retry won is registered
		s.o.Metrics.answerRetry("recovered")
	}
	if shadow {
		s.o.Bot.submitShadow(func(ctx context.Context) {
			_, err := s.o.Identity.Verify(ctx, string(offer))
			s.o.Relay.setShadow(pair, shadowResult(err))
		})
	}
	if j.unverified { // counted once really let through (readiness review m12); only awake joins get here unverified
		s.o.Bot.Metrics.VerifyUnavailable.Inc()
	}
	j.reply(http.StatusOK, resp.Header, []byte(rewritten), "answered")
}

// waitToRetry waits answerRetry before another forward, and reports false when
// retry (the client, or the join's WakeHold) would end before that forward had
// minRetryForward to answer in.
func (s *SignalServer) waitToRetry(retry context.Context) bool {
	if dl, ok := retry.Deadline(); ok && time.Until(dl) <= s.answerRetry+minRetryForward {
		return false
	}
	t := time.NewTimer(s.answerRetry)
	defer t.Stop()
	select {
	case <-retry.Done():
		return false
	case <-t.C:
		return true
	}
}

// forward sends the request to the backend's signaling port as plain HTTP
// with the original Host, and reads the response (at most MaxBody). id, when
// set, replaces the client's NetworkID in a join's path.
func (s *SignalServer) forward(ctx context.Context, b Backend, req *http.Request, id string, body []byte) (*http.Response, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, forwardTimeout)
	defer cancel()
	// GET /v1/join as is; a join's ID re-escaped, so BDS gets one segment
	// that decodes to the same ID, whatever escaping the client used.
	uri := req.URL.Path
	if cid, ok := joinID(req.URL.Path); ok {
		if id == "" {
			id = cid
		}
		uri = "/v1/join/" + url.PathEscape(id)
	}
	if req.URL.RawQuery != "" {
		uri += "?" + req.URL.RawQuery
	}
	out, err := http.NewRequestWithContext(ctx, req.Method, "http://"+b.Addr.String()+uri, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	out.Header = req.Header.Clone()
	out.Host = req.Host
	resp, err := s.hc.Do(out)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, s.o.MaxBody+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(rb)) > s.o.MaxBody {
		return nil, nil, errors.New("backend response over MaxBody")
	}
	return resp, rb, nil
}

// reply writes one response and asks the client to close, as BDS does.
func (j *join) reply(status int, h http.Header, body []byte, result string) {
	j.s.o.Metrics.signal(j.transport, result)
	h = h.Clone()
	if h == nil {
		h = http.Header{}
	}
	for _, k := range []string{"Connection", "Keep-Alive", "Content-Length", "Transfer-Encoding"} {
		h.Del(k)
	}
	resp := &http.Response{StatusCode: status, ProtoMajor: 1, ProtoMinor: 1, Header: h, ContentLength: int64(len(body)), Close: true}
	if len(body) > 0 {
		resp.Body = io.NopCloser(bytes.NewReader(body))
	}
	_ = j.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_ = resp.Write(j.rw)
}

func newWakeLimiter(limit int, window time.Duration) *wakeLimiter {
	return &wakeLimiter{limit: limit, window: window, byXUID: map[string][]time.Time{}}
}

// wakeLimiter counts each player's wake calls over the last window, less
// those handed back: a clear not-woken answer or a dial failure.
type wakeLimiter struct {
	limit     int
	window    time.Duration
	mu        sync.Mutex
	byXUID    map[string][]time.Time
	lastSweep time.Time
}

// reserve takes one of xuid's wakes before the API call, so concurrent joins
// cannot overshoot; release gives it back when the call woke nothing.
func (l *wakeLimiter) reserve(xuid string, now time.Time) (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fresh := func(ts []time.Time) []time.Time {
		return slices.DeleteFunc(ts, func(t time.Time) bool { return now.Sub(t) >= l.window })
	}
	if now.Sub(l.lastSweep) >= ipSweepEvery { // bounds the map to players seen this window
		l.lastSweep = now
		for x, ts := range l.byXUID {
			if ts = fresh(ts); len(ts) == 0 {
				delete(l.byXUID, x)
			} else {
				l.byXUID[x] = ts
			}
		}
	}
	ts := fresh(l.byXUID[xuid])
	if len(ts) >= l.limit {
		l.byXUID[xuid] = ts
		return time.Time{}, false
	}
	l.byXUID[xuid] = append(ts, now)
	return now, true
}

func (l *wakeLimiter) release(xuid string, at time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ts := l.byXUID[xuid]
	if i := slices.IndexFunc(ts, at.Equal); i >= 0 {
		l.byXUID[xuid] = slices.Delete(ts, i, i+1)
	}
}

// wakeBackoffCache holds each legacy port's last booting or refused wake
// answer from the API for ttl (Ruling M-5); a failed call is never
// held. Joins that miss together, before the first call returns, each call
// the API: that burst is bounded by the signaling rate limits. It holds at
// most one entry per published legacy port.
type wakeBackoffCache struct {
	ttl    time.Duration
	mu     sync.Mutex
	byPort map[int]cachedWake
}

type cachedWake struct {
	at  time.Time
	res WakeResult
}

func (c *wakeBackoffCache) get(port int, now time.Time) (WakeResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	w, ok := c.byPort[port]
	if ok && now.Sub(w.at) >= c.ttl {
		delete(c.byPort, port)
		return WakeResult{}, false
	}
	return w.res, ok
}

func (c *wakeBackoffCache) put(port int, w cachedWake) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.byPort[port] = w
}
