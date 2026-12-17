package server

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/itzg/mc-router/botguard"
	"github.com/itzg/mc-router/mcproto"
	"github.com/pires/go-proxyproto"
)

// knownGoodSession is how long a session must stay open to mint its source.
const knownGoodSession = 10 * time.Minute

// botJoin is the bot-join protection wired into the connector (uniz fork).
type botJoin struct {
	guard *botguard.Guard
	store *botguard.Store
	m     *botguard.Metrics
	now   func() time.Time
}

// UseBotGuard turns on bot-join detection, the rejoin challenge and known-good
// minting.
func (c *Connector) UseBotGuard(g *botguard.Guard, st *botguard.Store, m *botguard.Metrics) {
	c.bot = &botJoin{guard: g, store: st, m: m, now: time.Now}
}

// isJoinIntent is every handshake past status: login (2), transfer (3) and any
// other value DecodeHandshake accepts, which is the wake branch's own gate.
func isJoinIntent(s mcproto.State) bool {
	return s > mcproto.StateStatus
}

// botSource returns the key a client is counted and challenged under, and
// whether it may record or match known-good.
func (c *Connector) botSource(frontendConn net.Conn, clientAddr net.Addr) (key string, ok bool) {
	tcp, isTCP := clientAddr.(*net.TCPAddr)
	if !isTCP {
		return clientAddr.String(), false
	}
	ip := tcp.AddrPort().Addr().Unmap()
	if key, ok := botguard.Source(ip, c.proxiedFromTrustedNet(frontendConn)); ok {
		return key, true
	}
	return ip.String(), false
}

// proxiedFromTrustedNet reports whether the client address came from a PROXY
// header the listener used because the peer is in --trusted-proxies. Without
// trusted proxies createProxyProtoPolicy uses every header, so none is trusted.
func (c *Connector) proxiedFromTrustedNet(conn net.Conn) bool {
	pc, ok := conn.(*proxyproto.Conn)
	if !ok || len(c.trustedProxyNets) == 0 {
		return false
	}
	return trustedProxyHeader(pc.ProxyHeader())
}

// trustedProxyHeader reports whether a header the listener kept (nil when the
// policy ignored it) carries a client address; without one RemoteAddr is the
// proxy's own.
func trustedProxyHeader(h *proxyproto.Header) bool {
	return h != nil && !h.Command.IsLocal() && h.SourceAddr != nil
}

// verdict is the bot guard's answer for one join attempt.
type verdict int

const (
	admitted   verdict = iota
	challenged         // an unknown source while the server is under attack and filtered
)

// admit counts one join attempt (unless exempt: the player holds a waiting
// marker, N-1) and returns challenged for an unknown source while the server is
// under attack and its profile filters (Guard.Filtering: the profile's
// mitigation, not paused). A known-good source or a held rejoin pass (rj:, the
// challenge's or the API's bot-lobby pass) is admitted. It never kicks and
// never runs the challenge: the caller routes a challenged join to the bot
// lobby or to challenge. Any store error admits, counted in
// bot_challenge_total as store_error; a held pass is counted as passed.
// name is the Login Start name; the challenge, not admit, waits per name.
func (b *botJoin) admit(ctx context.Context, serverID, src, name string, srcOK, exempt bool) verdict {
	var known bool
	var err error
	if srcOK {
		known, err = b.store.KnownGood(ctx, src)
	}
	if !exempt {
		b.guard.Attempt(serverID, src, known)
	}
	if known || !b.guard.Filtering(serverID) || !b.guard.UnderAttack(serverID) || !challengeable(src, srcOK) {
		return admitted
	}
	if err == nil { // a known-good lookup error lets the attempt through
		var pass bool
		if pass, err = b.store.RejoinPassHeld(ctx, serverID, src, b.now()); err == nil && !pass {
			return challenged
		}
	}
	result := "passed"
	if err != nil {
		result = "store_error"
	}
	b.m.BotChallenge.WithLabelValues(serverID, result).Inc()
	return admitted
}

// challenge runs today's rejoin challenge on a challenged join: the wait is per
// Login Start name ("" when it has none: the source's); protocol picks the
// form of the kick (kickBot, style.go). It returns true when the attempt
// passed, or the store failed (counted as store_error), and false after
// kicking. Each call is counted in bot_challenge_total by its result.
func (b *botJoin) challenge(ctx context.Context, conn net.Conn, serverID, src, name string, protocol int) bool {
	result := "kicked"
	switch pass, err := b.store.Rejoin(ctx, serverID, src, name, b.now()); {
	case err != nil:
		result = "store_error"
	case pass:
		result = "passed"
	}
	b.m.BotChallenge.WithLabelValues(serverID, result).Inc()
	if result != "kicked" {
		return true
	}
	_ = mcproto.WriteLoginDisconnect(conn, kickJSON(kickBot, protocol))
	return false
}

// modeObserver reports a fresh login session's mode verdict for serverID to
// the guard; "none" is counted here, since ObserveMode ignores it.
func (b *botJoin) modeObserver(serverID string) *loginReplyObserver {
	return &loginReplyObserver{report: func(m botguard.Mode) {
		if m == botguard.ModeUnknown {
			b.m.ModeVerdicts.WithLabelValues(m.String()).Inc()
			return
		}
		b.guard.ObserveMode(serverID, m)
	}}
}

// challengeable reports whether src keys one client: a Source key, or a public
// address that reached the router directly. Without a trusted PROXY header a
// private or loopback address is a proxy's own (the relay's, when its header
// is missing), shared by every player behind it, so it is never challenged
// (readiness review S3).
func challengeable(src string, srcOK bool) bool {
	ip, _ := netip.ParseAddr(src) // not an IP: the zero Addr, which Source refuses
	_, public := botguard.Source(ip, true)
	return srcOK || public
}

// mint records src as known-good, in the background, when its session began at
// least 10 minutes ago on a route that still mints for the same server, and
// the server was not under attack during it (DEVIATIONS #1961).
func (b *botJoin) mint(ctx context.Context, routes IRoutes, resolvedHost, serverID, src string, began time.Time) {
	if b.now().Sub(began) < knownGoodSession {
		return
	}
	if id, mint := routes.GetBotGuardInfo(resolvedHost); !mint || id != serverID {
		return
	}
	go func() {
		// the session may have ended because the router is stopping
		ctx := context.WithoutCancel(ctx)
		if b.guard.AttackDuring(ctx, serverID, began) {
			return
		}
		if added, _ := b.store.MarkKnownGood(ctx, src, serverID); added {
			b.m.KnownGoodAdded.WithLabelValues(serverID).Inc()
		}
	}()
}
