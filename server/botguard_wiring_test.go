package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	mrserver "github.com/alicebob/miniredis/v2/server"
	"github.com/itzg/mc-router/botguard"
	"github.com/itzg/mc-router/mcproto"
	"github.com/pires/go-proxyproto"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
)

const (
	botHost    = "mc.example.com"
	botID      = "abc123"
	botSrc     = "1.2.3.4" // public, so a trusted PROXY source may be known-good
	backendHi  = "backend-says-hi"
	intentPing = mcproto.State(1)
	intentJoin = mcproto.State(2)
	intentXfer = mcproto.State(3)
	intentOdd  = mcproto.State(4) // no such intent; DecodeHandshake accepts any varint
)

type botClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *botClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *botClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type botLabOpts struct {
	target     ScalingTarget // default: the k8s target game:mc-<botID>
	noTarget   bool
	asleep     bool // the backend refuses; the waker reports on woke
	mint       bool
	mitigation bool
	untrusted  bool // the router does not trust the test client's PROXY header
	// reply, when set, is what the backend sends instead of its Disconnect;
	// hold, when set, is waited on before it does; closeAfterReply then
	// half-closes (a full close with the Login Start unread would send an RST).
	reply           []byte
	hold            chan struct{}
	closeAfterReply bool
}

type botLab struct {
	c        *Connector
	routes   IRoutes
	guard    *botguard.Guard
	store    *botguard.Store
	m        *botguard.Metrics
	reg      *prometheus.Registry
	mr       *miniredis.Miniredis
	clk      *botClock
	addr     string
	backend  string
	woke     chan struct{}
	accepted atomic.Int32 // connections that sent bytes (proxied sessions)
	dialed   atomic.Int32 // every TCP connection, the wake path's probe included
	// host and protocol are what dialHandshake sends ("" and 0: botHost, 758).
	host     string
	protocol int
	waker    WakerFunc     // the route's waker
	target   ScalingTarget // the route's scaling target
}

// newBotLab runs a real PROXY-protocol listener in front of one routed server,
// with the bot guard on a miniredis store. The backend greets every connection
// with a login Disconnect carrying backendHi, so a client can tell "proxied to
// the backend" from "kicked by the router".
func newBotLab(t *testing.T, o botLabOpts) *botLab {
	t.Helper()
	l := &botLab{clk: &botClock{t: time.Unix(1_800_000_000, 0)}, woke: make(chan struct{}, 8)}

	l.mr = miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: l.mr.Addr(), ContextTimeoutEnabled: true})
	t.Cleanup(func() { _ = client.Close() })
	require.NoError(t, client.Ping(t.Context()).Err())
	var err error
	l.store, err = botguard.NewStore(client)
	require.NoError(t, err)
	l.store.SetTimeoutForTest(time.Second)
	l.reg = prometheus.NewRegistry()
	l.m = botguard.NewMetrics(l.reg, "mc_router", false)
	l.guard = botguard.New(botguard.Config{Router: "mc-router", Node: "node-a", Now: l.clk.now,
		Defaults: botguard.LegacySettings(o.mitigation, false, 6, 5, 0, 0)}, l.store, l.m)

	l.backend = "127.0.0.1:1" // refuses at once: the probe treats the server as asleep
	if !o.asleep {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })
		l.backend = ln.Addr().String()
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				l.dialed.Add(1)
				go func() {
					defer conn.Close()
					// the wake path's probe dials and closes without a PROXY header
					var b [1]byte
					if _, err := conn.Read(b[:]); err != nil {
						return
					}
					l.accepted.Add(1)
					if o.hold != nil {
						<-o.hold
					}
					if o.reply != nil {
						_, _ = conn.Write(o.reply)
						if o.closeAfterReply {
							_ = conn.(*net.TCPConn).CloseWrite()
						}
					} else {
						_ = mcproto.WriteLoginDisconnect(conn, `{"text":"`+backendHi+`"}`)
					}
					_, _ = io.Copy(io.Discard, conn)
				}()
			}
		}()
	}

	l.routes = NewRoutes(t.Context())
	l.routes.WithBotTracker(l.guard)
	waker := func(ctx context.Context) (string, error) {
		if o.asleep {
			l.woke <- struct{}{}
			return "", nil
		}
		return l.backend, nil
	}
	target := o.target
	if target == nil && !o.noTarget {
		target = NewK8sScalingTarget("game", "mc-"+botID)
	}
	l.routes.CreateMapping(botHost, l.backend, target, waker, nil, "", "")
	l.routes.SetKnownGoodMint(botHost, o.mint)
	l.waker, l.target = waker, target

	l.c = NewConnector(t.Context(), l.routes, nil, discardMetricsBuilder{}.BuildConnectorMetrics(), true, false, nil, false)
	trusted := []string{"127.0.0.0/8"}
	if o.untrusted {
		trusted = []string{"192.0.2.0/24"}
	}
	l.c.UseReceiveProxyProto(parseTrustedProxyNets(trusted))
	l.c.UseBotGuard(l.guard, l.store, l.m)
	l.c.bot.now = l.clk.now

	ln, err := l.c.createListener("127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	l.addr = ln.Addr().String()
	go l.c.acceptConnections(ln, 0)
	return l
}

// dial opens a connection from src through the PROXY listener and sends a
// handshake with the given intent (and a Login Start as "steve" for intent 2).
func (l *botLab) dial(t *testing.T, src string, intent mcproto.State) net.Conn {
	t.Helper()
	return l.dialAs(t, src, intent, "steve")
}

// dialAs is dial with the Login Start name for intents 2 and 3; src "" sends
// no PROXY header.
func (l *botLab) dialAs(t *testing.T, src string, intent mcproto.State, name string) net.Conn {
	t.Helper()
	conn := l.dialHandshake(t, src, intent)
	_, err := conn.Write(l.afterHandshake(intent, name))
	require.NoError(t, err)
	return conn
}

// handshake is the handshake frame dialHandshake sends.
func (l *botLab) handshake(intent mcproto.State) []byte {
	host, protocol := l.host, l.protocol
	if host == "" {
		host = botHost
	}
	if protocol == 0 {
		protocol = 758
	}
	var b bytes.Buffer
	_ = writeTestPacket(&b, 0x00, func(w io.Writer) {
		_ = mcproto.WriteVarInt(w, int32(protocol))
		_ = mcproto.WriteString(w, host)
		_, _ = w.Write([]byte{0x63, 0xdd})
		_ = mcproto.WriteVarInt(w, int32(intent))
	})
	return b.Bytes()
}

// afterHandshake is what dialAs sends after the handshake: a Login Start as
// name (and a zero UUID from 1.20.2 on) for intents 2 and 3, a status request
// for intent 1.
func (l *botLab) afterHandshake(intent mcproto.State, name string) []byte {
	var b bytes.Buffer
	switch intent {
	case intentJoin, intentXfer:
		_ = writeTestPacket(&b, 0x00, func(w io.Writer) {
			_ = mcproto.WriteString(w, name)
			if l.protocol >= int(mcproto.ProtocolVersion1_20_2) { // 1.20.2+ always sends the UUID
				_, _ = w.Write(make([]byte, 16))
			}
		})
	case intentPing:
		_ = writeTestPacket(&b, 0x00, nil)
	}
	return b.Bytes()
}

// dialHandshake opens a connection from src (a PROXY header unless src is
// "") and sends only the handshake, to l.host (default botHost) at
// l.protocol (default 758).
func (l *botLab) dialHandshake(t *testing.T, src string, intent mcproto.State) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", l.addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	if src != "" { // "" sends no PROXY header
		_, err = fmt.Fprintf(conn, "PROXY TCP4 %s 10.0.0.1 40000 25565\r\n", src)
		require.NoError(t, err)
	}
	_, err = conn.Write(l.handshake(intent))
	require.NoError(t, err)
	return conn
}

// reply reads the first login Disconnect on conn and returns its text ("" when
// none arrived).
func reply(conn net.Conn) string {
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	frame, err := mcproto.ReadFrame(bufio.NewReader(conn), &net.TCPAddr{})
	if err != nil {
		return ""
	}
	r := strings.NewReader(string(frame.Payload))
	if id, err := mcproto.ReadVarInt(r); err != nil || id != mcproto.PacketIdLoginDisconnect {
		return ""
	}
	s, _ := mcproto.ReadString(r)
	if text, err := plainChat(s); err == nil {
		return text
	}
	return s
}

// join is one attempt from src; it returns what the client was told.
func (l *botLab) join(t *testing.T, src string, intent mcproto.State) string {
	t.Helper()
	conn := l.dial(t, src, intent)
	defer conn.Close()
	return reply(conn)
}

func (l *botLab) attempts(kind string) float64 {
	return testutil.ToFloat64(l.m.JoinAttempts.WithLabelValues(botID, kind))
}

func assertAttackKick(t *testing.T, got string) {
	t.Helper()
	assert.Contains(t, got, "⚔ เซิร์ฟนี้กำลังถูกโจมตีด้วยบอท\nรอ 5 วินาทีแล้วกด Join ใหม่ได้เลย")
	assert.Contains(t, got, "Under a bot attack — wait 5 seconds, then join again")
}

func TestBotJoinUnknownKickedThenAdmittedAfter5s(t *testing.T) {
	l := newBotLab(t, botLabOpts{mitigation: true})
	l.guard.ForceAttackForTest(botID)

	assertAttackKick(t, l.join(t, botSrc, intentJoin))
	assert.Equal(t, int32(0), l.dialed.Load(), "nothing is dialled for a kicked attempt, not even the probe")
	l.clk.advance(5 * time.Second)
	assert.Equal(t, backendHi, l.join(t, botSrc, intentJoin), "the retry 5 s later reaches the backend")
	assert.Equal(t, 2.0, l.attempts("unknown"))
}

func TestBotJoinRetryUnder5sNeverPasses(t *testing.T) {
	l := newBotLab(t, botLabOpts{mitigation: true})
	l.guard.ForceAttackForTest(botID)

	assertAttackKick(t, l.join(t, botSrc, intentJoin))
	for range 5 {
		l.clk.advance(4 * time.Second)
		assertAttackKick(t, l.join(t, botSrc, intentJoin))
	}
	assert.Equal(t, int32(0), l.accepted.Load())
}

// Readiness review B1, probe 1: a bot retrying every 4 s from a shared
// address no longer keeps out a player behind it who waits.
func TestBotJoinFastRetrierDoesNotLockOutAnotherPlayer(t *testing.T) {
	l := newBotLab(t, botLabOpts{mitigation: true})
	l.guard.ForceAttackForTest(botID)
	joinAs := func(name string) string {
		conn := l.dialAs(t, botSrc, intentJoin, name)
		defer conn.Close()
		return reply(conn)
	}

	assertAttackKick(t, joinAs("bot")) // 0 s
	l.clk.advance(time.Second)
	assertAttackKick(t, joinAs("alex")) // 1 s
	l.clk.advance(3 * time.Second)
	assertAttackKick(t, joinAs("bot")) // 4 s
	l.clk.advance(4 * time.Second)
	assertAttackKick(t, joinAs("bot")) // 8 s
	l.clk.advance(2 * time.Second)
	assert.Equal(t, backendHi, joinAs("alex"), "alex waited 9 s under its own name")
}

func (l *botLab) challenges(result string) float64 {
	return testutil.ToFloat64(l.m.BotChallenge.WithLabelValues(botID, result))
}

// Readiness review S1: every challenged attempt is counted by its result.
func TestBotJoinChallengeCounted(t *testing.T) {
	t.Run("kicked, then passed, then within the pass", func(t *testing.T) {
		l := newBotLab(t, botLabOpts{mitigation: true})
		l.guard.ForceAttackForTest(botID)
		assertAttackKick(t, l.join(t, botSrc, intentJoin))
		assert.Equal(t, 1.0, l.challenges("kicked"))
		l.clk.advance(5 * time.Second)
		assert.Equal(t, backendHi, l.join(t, botSrc, intentJoin))
		assert.Equal(t, backendHi, l.join(t, botSrc, intentJoin))
		assert.Equal(t, 2.0, l.challenges("passed"))
		assert.Equal(t, 0.0, l.challenges("store_error"))
	})

	for _, cmd := range []string{"EXISTS", "MGET"} { // the known-good lookup, the rejoin read
		t.Run("store error on "+cmd, func(t *testing.T) {
			l := newBotLab(t, botLabOpts{mitigation: true})
			l.guard.ForceAttackForTest(botID)
			failOn(l.mr, cmd)
			assert.Equal(t, backendHi, l.join(t, botSrc, intentJoin))
			assert.Equal(t, 1.0, l.challenges("store_error"))
			assert.Equal(t, 0.0, l.challenges("passed"))
		})
	}

	t.Run("nothing counted when not challenged", func(t *testing.T) {
		l := newBotLab(t, botLabOpts{mitigation: false})
		l.guard.ForceAttackForTest(botID)
		assert.Equal(t, backendHi, l.join(t, botSrc, intentJoin), "mitigation off")
		l2 := newBotLab(t, botLabOpts{mitigation: true})
		require.NoError(t, l2.mr.Set("kg:"+botSrc, "other-server"))
		l2.guard.ForceAttackForTest(botID)
		assert.Equal(t, backendHi, l2.join(t, botSrc, intentJoin), "known-good")
		assert.Equal(t, 0, testutil.CollectAndCount(l.m.BotChallenge)+testutil.CollectAndCount(l2.m.BotChallenge))
	})
}

// Readiness review S3: a trusted peer that sends no PROXY header (the relay
// after a config regression) leaves every player on the relay's own private
// address. That key is not one client, so it is never challenged.
func TestBotJoinUntrustedSourceIsNotChallenged(t *testing.T) {
	l := newBotLab(t, botLabOpts{mitigation: true})
	l.guard.ForceAttackForTest(botID)
	conn := l.dialAs(t, "", intentJoin, "steve")
	defer conn.Close()
	assert.Equal(t, backendHi, reply(conn))
	assert.Equal(t, 1.0, l.attempts("unknown"), "still counted for detection")
	assert.Empty(t, l.mr.Keys(), "no rejoin state for a shared key")
	assert.Equal(t, 0, testutil.CollectAndCount(l.m.BotChallenge))
}

// Readiness review F10: a public peer that is not a trusted proxy is keyed by
// its own address (any header it sent is ignored by the listener) and is
// challenged under mitigation.
func TestBotJoinUntrustedPublicPeerIsChallenged(t *testing.T) {
	l := newBotLab(t, botLabOpts{mitigation: true})
	l.guard.ForceAttackForTest(botID)
	conn, client := net.Pipe()
	t.Cleanup(func() { _ = conn.Close(); _ = client.Close() })
	go func() { _, _ = io.Copy(io.Discard, client) }()

	src, ok := l.c.botSource(conn, &net.TCPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 40000})
	assert.Equal(t, "203.0.113.9", src, "keyed by the peer's own address")
	assert.False(t, ok, "never known-good")
	require.Equal(t, challenged, l.c.bot.admit(t.Context(), botID, src, "steve", ok, false))
	assert.False(t, l.c.bot.challenge(t.Context(), conn, botID, src, "steve", 758), "kicked")
	assert.Equal(t, 1.0, l.challenges("kicked"))
}

func TestChallengeable(t *testing.T) {
	assert.True(t, challengeable("203.0.113.9", true), "a trusted Source key")
	assert.True(t, challengeable("203.0.113.9", false), "a public peer that reached the router directly")
	assert.True(t, challengeable("2001:db8:1:2::9", false), "a public IPv6 peer")
	assert.False(t, challengeable("10.77.77.5", false), "the relay without its header")
	assert.False(t, challengeable("127.0.0.1", false), "loopback")
	assert.False(t, challengeable("fe80::1", false), "link-local")
	assert.False(t, challengeable("@", false), "not an IP (a non-TCP address)")
}

func TestBotJoinKnownGoodPassesFirstTry(t *testing.T) {
	t.Run("trusted PROXY source", func(t *testing.T) {
		l := newBotLab(t, botLabOpts{mitigation: true})
		require.NoError(t, l.mr.Set("kg:"+botSrc, "other-server"))
		l.guard.ForceAttackForTest(botID)

		assert.Equal(t, backendHi, l.join(t, botSrc, intentJoin))
		assert.Equal(t, 1.0, l.attempts("known"))
		assert.Equal(t, 0.0, l.attempts("unknown"))
	})

	// The header is ignored, so the attempt keys on the peer's own loopback
	// address: never known-good, and not challenged either (review S3).
	t.Run("a PROXY header from an untrusted peer never matches", func(t *testing.T) {
		l := newBotLab(t, botLabOpts{mitigation: true, untrusted: true})
		require.NoError(t, l.mr.Set("kg:"+botSrc, "other-server"))
		l.guard.ForceAttackForTest(botID)

		assert.Equal(t, backendHi, l.join(t, botSrc, intentJoin))
		assert.Equal(t, 1.0, l.attempts("unknown"))
		assert.Equal(t, 0.0, l.attempts("known"))
	})
}

func TestBotJoinStatusPingDoesNotTouchRejoin(t *testing.T) {
	l := newBotLab(t, botLabOpts{mitigation: true})
	l.guard.ForceAttackForTest(botID)

	assertAttackKick(t, l.join(t, botSrc, intentJoin))
	l.clk.advance(3 * time.Second)
	assert.Equal(t, backendHi, l.join(t, botSrc, intentPing), "a status ping is proxied, never challenged")
	l.clk.advance(2 * time.Second)
	assert.Equal(t, backendHi, l.join(t, botSrc, intentJoin), "5 s still counts from the first attempt")
	assert.Equal(t, 2.0, l.attempts("unknown"), "the ping is not a join attempt")
}

// A transfer carries a Login Start name like a login, so its wait is per name.
func TestBotJoinTransferIntentIsChallenged(t *testing.T) {
	l := newBotLab(t, botLabOpts{mitigation: true})
	l.guard.ForceAttackForTest(botID)

	assertAttackKick(t, l.join(t, botSrc, intentXfer))
	assert.Equal(t, 1.0, l.attempts("unknown"))
	assert.Eventually(t, func() bool { return l.mr.Exists("rjn:" + botID + ":" + botSrc + ":steve") },
		2*time.Second, 10*time.Millisecond, "the wait is the name's")
	assert.False(t, l.mr.Exists("rj:"+botID+":"+botSrc), "not the source's")
}

// A transfer whose Login Start never arrives (the client half-closed after the
// handshake) has no name: its wait is the source's.
func TestBotJoinTransferWithoutNameWaitsOnSource(t *testing.T) {
	l := newBotLab(t, botLabOpts{mitigation: true})
	l.guard.ForceAttackForTest(botID)

	conn := l.dialHandshake(t, botSrc, intentXfer)
	require.NoError(t, conn.(*net.TCPConn).CloseWrite())
	assertAttackKick(t, reply(conn))
	assert.Eventually(t, func() bool { return l.mr.Exists("rj:" + botID + ":" + botSrc) },
		2*time.Second, 10*time.Millisecond, "the wait is the source's")
	for _, k := range l.mr.Keys() {
		assert.False(t, strings.HasPrefix(k, "rjn:"), k)
	}
}

// Review I1: every handshake the wake branch would act on (NextState > 1) is
// counted and challenged, not only 2 and 3.
func TestBotJoinOddIntentToAsleepServerIsChallengedAndDoesNotWake(t *testing.T) {
	l := newBotLab(t, botLabOpts{mitigation: true, asleep: true})
	l.guard.ForceAttackForTest(botID)

	assertAttackKick(t, l.join(t, botSrc, intentOdd))
	assertNotWoken(t, l)
	assert.Equal(t, 1.0, l.attempts("unknown"))
}

// Review M1: an asleep server under attack with the store up. The unknown
// source is kicked and nothing is woken; a retry 2 minutes later passes and wakes it.
func TestBotJoinAsleepServerUnderAttack(t *testing.T) {
	l := newBotLab(t, botLabOpts{mitigation: true, asleep: true})
	l.guard.ForceAttackForTest(botID)

	assertAttackKick(t, l.join(t, botSrc, intentJoin))
	assertNotWoken(t, l)

	l.clk.advance(2 * time.Minute)
	assert.Contains(t, l.join(t, botSrc, intentJoin), "➜ กำลังเปิดเซิร์ฟ")
	select {
	case <-l.woke:
	case <-time.After(2 * time.Second):
		t.Fatal("the retry did not wake the server")
	}
}

func assertNotWoken(t *testing.T, l *botLab) {
	t.Helper()
	select {
	case <-l.woke:
		t.Fatal("a kicked attempt woke the server")
	case <-time.After(300 * time.Millisecond):
	}
}

// Review M5: a header with no source address leaves RemoteAddr on the proxy's
// own address, so it must not count as trusted. go-proxyproto v0.15.0 never
// decodes one from the wire (v2 refuses PROXY+UNSPEC, v1 UNKNOWN is LOCAL), so
// the decision is checked on the header itself.
func TestTrustedProxyHeaderNeedsASourceAddress(t *testing.T) {
	src := &net.TCPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 40000}
	assert.True(t, trustedProxyHeader(&proxyproto.Header{Command: proxyproto.PROXY, SourceAddr: src}))
	assert.False(t, trustedProxyHeader(&proxyproto.Header{Command: proxyproto.PROXY}), "no source address")
	assert.False(t, trustedProxyHeader(&proxyproto.Header{Command: proxyproto.LOCAL, SourceAddr: src}), "LOCAL")
	assert.False(t, trustedProxyHeader(nil), "header ignored by the policy")
}

func TestBotJoinNoServerIDProxiesAsToday(t *testing.T) {
	cases := map[string]botLabOpts{
		"k8s Service not named mc-<id>": {target: NewK8sScalingTarget("game", "velocity")},
		"k8s Service named mc-":         {target: NewK8sScalingTarget("game", "mc-")},
		"no scaling target":             {noTarget: true},
	}
	for name, o := range cases {
		t.Run(name, func(t *testing.T) {
			o.mitigation = true
			l := newBotLab(t, o)
			l.guard.ForceAttackForTest(botID)
			assert.Equal(t, backendHi, l.join(t, botSrc, intentJoin))
			assert.Equal(t, 0, testutil.CollectAndCount(l.m.JoinAttempts), "nothing counted")
		})
	}

	t.Run("default route", func(t *testing.T) {
		l := newBotLab(t, botLabOpts{mitigation: true})
		l.guard.ForceAttackForTest(botID)
		require.True(t, l.routes.RemoveMapping(botHost))
		l.routes.SetDefaultRoute(l.backend, NewK8sScalingTarget("game", "mc-"+botID), nil, nil, "", "")
		assert.Equal(t, backendHi, l.join(t, botSrc, intentJoin))
		assert.Equal(t, 0, testutil.CollectAndCount(l.m.JoinAttempts), "nothing counted")
	})
}

func TestBotJoinStoreDownAdmitsAndWakes(t *testing.T) {
	t.Run("store closed: an asleep server under attack wakes on one join", func(t *testing.T) {
		l := newBotLab(t, botLabOpts{mitigation: true, asleep: true})
		l.guard.ForceAttackForTest(botID)
		l.mr.Close()

		got := l.join(t, botSrc, intentJoin)
		assert.Contains(t, got, "➜ กำลังเปิดเซิร์ฟ")
		select {
		case <-l.woke:
		case <-time.After(2 * time.Second):
			t.Fatal("the server was not woken")
		}
		assert.Equal(t, 1.0, l.attempts("unknown"))
	})

	t.Run("known-good lookup error: counted as unknown, never challenged", func(t *testing.T) {
		l := newBotLab(t, botLabOpts{mitigation: true})
		l.guard.ForceAttackForTest(botID)
		failOn(l.mr, "EXISTS")

		assert.Equal(t, backendHi, l.join(t, botSrc, intentJoin))
		assert.Equal(t, 1.0, l.attempts("unknown"))
	})

	t.Run("rejoin read error: admitted", func(t *testing.T) {
		l := newBotLab(t, botLabOpts{mitigation: true})
		l.guard.ForceAttackForTest(botID)
		failOn(l.mr, "MGET") // the rejoin read: the source's key and the name's in one call

		assert.Equal(t, backendHi, l.join(t, botSrc, intentJoin))
	})
}

// failOn makes miniredis answer one command with an error.
func failOn(mr *miniredis.Miniredis, cmd string) {
	mr.Server().SetPreHook(func(p *mrserver.Peer, c string, _ ...string) bool {
		if strings.EqualFold(c, cmd) {
			p.WriteError("ERR injected")
			return true
		}
		return false
	})
}

func TestBotJoinMitigationOffNeverKicks(t *testing.T) {
	l := newBotLab(t, botLabOpts{mitigation: false})
	l.guard.ForceAttackForTest(botID)

	assert.Equal(t, backendHi, l.join(t, botSrc, intentJoin))
	assert.Equal(t, 1.0, l.attempts("unknown"), "detection still counts")
}

func TestBotJoinMintsAfterTenMinutesOnlyWhenAnnotated(t *testing.T) {
	cases := []struct {
		name   string
		o      botLabOpts
		intent mcproto.State
		held   time.Duration
		minted bool
	}{
		{"annotated, 10 min", botLabOpts{mint: true}, intentJoin, 10 * time.Minute, true},
		{"annotated, transfer, 10 min", botLabOpts{mint: true}, intentXfer, 10 * time.Minute, true},
		{"annotated, just under 10 min", botLabOpts{mint: true}, intentJoin, 10*time.Minute - time.Second, false},
		{"not annotated, 10 min", botLabOpts{mint: false}, intentJoin, 10 * time.Minute, false},
		{"untrusted source, 10 min", botLabOpts{mint: true, untrusted: true}, intentJoin, 10 * time.Minute, false},
		{"status connection, 10 min", botLabOpts{mint: true}, intentPing, 10 * time.Minute, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newBotLab(t, tc.o)
			conn := l.dial(t, botSrc, tc.intent)
			require.Equal(t, backendHi, reply(conn), "the session is open")
			l.clk.advance(tc.held)
			require.NoError(t, conn.Close())
			require.Eventually(t, func() bool { return atomic.LoadInt32(&l.c.totalActiveConnections) == 0 },
				3*time.Second, 10*time.Millisecond, "the session ended")

			minted := func() bool { return l.mr.Exists("kg:" + botSrc) }
			if tc.minted {
				require.Eventually(t, minted, 2*time.Second, 10*time.Millisecond)
				v, _ := l.mr.Get("kg:" + botSrc)
				assert.Equal(t, botID, v, "the entry records the server that qualified it")
				assert.Equal(t, 1.0, testutil.ToFloat64(l.m.KnownGoodAdded.WithLabelValues(botID)))
			} else {
				assert.Never(t, minted, 300*time.Millisecond, 10*time.Millisecond)
				assert.Equal(t, 0, testutil.CollectAndCount(l.m.KnownGoodAdded))
			}
		})
	}
}

func TestBotJoinCountsAgainAfterRouteReturns(t *testing.T) {
	l := newBotLab(t, botLabOpts{})
	assert.Equal(t, backendHi, l.join(t, botSrc, intentJoin))
	assert.Equal(t, 1.0, l.attempts("unknown"))

	require.True(t, l.routes.RemoveMapping(botHost))
	assert.Equal(t, 0, testutil.CollectAndCount(l.m.JoinAttempts), "the last route's removal forgot the server")

	l.routes.CreateMapping(botHost, l.backend, NewK8sScalingTarget("game", "mc-"+botID),
		func(context.Context) (string, error) { return l.backend, nil }, nil, "", "")
	assert.Equal(t, backendHi, l.join(t, botSrc, intentJoin))
	assert.Equal(t, 1.0, l.attempts("unknown"), "counted again once the route is back")
}

type fakeBotTracker struct {
	mu      sync.Mutex
	tracked []string
	forgot  []string
}

func (f *fakeBotTracker) Track(id string) {
	f.mu.Lock()
	f.tracked = append(f.tracked, id)
	f.mu.Unlock()
}
func (f *fakeBotTracker) Forget(id string) {
	f.mu.Lock()
	f.forgot = append(f.forgot, id)
	f.mu.Unlock()
}

func TestRoutesForgetOnLastRouteOnly(t *testing.T) {
	target := func(id string) ScalingTarget { return NewK8sScalingTarget("game", "mc-"+id) }
	setup := func(t *testing.T) (IRoutes, *fakeBotTracker) {
		f := &fakeBotTracker{}
		r := NewRoutes(t.Context())
		r.WithBotTracker(f)
		r.CreateMapping("a.com", "a:25565", target("x"), nil, nil, "", "")
		r.CreateMapping("b.com", "a:25565", target("x"), nil, nil, "", "")
		return r, f
	}

	t.Run("removing one of two routes keeps the server; the last forgets it", func(t *testing.T) {
		r, f := setup(t)
		assert.Contains(t, f.tracked, "x")
		r.RemoveMapping("a.com")
		assert.Empty(t, f.forgot)
		r.RemoveMapping("b.com")
		assert.Equal(t, []string{"x"}, f.forgot)
	})

	t.Run("Reset forgets every server", func(t *testing.T) {
		r, f := setup(t)
		r.CreateMapping("c.com", "c:25565", target("y"), nil, nil, "", "")
		r.Reset()
		assert.ElementsMatch(t, []string{"x", "y"}, f.forgot)
	})

	t.Run("UpdateMapping to another id forgets the old one once no route has it", func(t *testing.T) {
		r, f := setup(t)
		r.UpdateMapping("a.com", "a:25565", target("x"), nil, nil, "", "")
		assert.Empty(t, f.forgot, "same id")
		r.UpdateMapping("a.com", "a:25565", target("y"), nil, nil, "", "")
		assert.Empty(t, f.forgot, "b.com still routes x")
		assert.Contains(t, f.tracked, "y")
		r.UpdateMapping("b.com", "a:25565", target("y"), nil, nil, "", "")
		assert.Equal(t, []string{"x"}, f.forgot)
	})

	t.Run("routes without a server id are never tracked", func(t *testing.T) {
		f := &fakeBotTracker{}
		r := NewRoutes(t.Context())
		r.WithBotTracker(f)
		r.CreateMapping("a.com", "a:25565", nil, nil, nil, "", "")
		r.CreateMapping("b.com", "a:25565", NewK8sScalingTarget("game", "velocity"), nil, nil, "", "")
		r.RemoveMapping("a.com")
		r.RemoveMapping("b.com")
		assert.Empty(t, f.tracked)
		assert.Empty(t, f.forgot)
	})
}

func TestK8sReadsMintAnnotationAndServerID(t *testing.T) {
	svc := func(name, mint string) *v1.Service {
		s := &v1.Service{}
		ann := `"mc-router.itzg.me/externalServerName": "a.com,b.com"`
		if mint != "" {
			ann += `, "uniz.host/knownGoodMint": "` + mint + `"`
		}
		require.NoError(t, json.Unmarshal([]byte(`{"metadata": {"name": "`+name+`", "namespace": "game", "annotations": {`+ann+`}}, "spec":{"clusterIP": "10.0.0.5"}}`), s))
		return s
	}
	routes := NewRoutes(t.Context())
	w := &K8sWatcher{routesHandler: routes}

	w.handleAdd(svc("mc-abc", "true"))
	for _, host := range []string{"a.com", "b.com"} {
		id, mint := routes.GetBotGuardInfo(host)
		assert.Equal(t, "abc", id, host)
		assert.True(t, mint, host)
	}

	w.handleUpdate(svc("mc-abc", "true"), svc("mc-abc", ""))
	id, mint := routes.GetBotGuardInfo("a.com")
	assert.Equal(t, "abc", id)
	assert.False(t, mint, "annotation removed")

	w.handleUpdate(svc("mc-abc", ""), svc("mc-abc", "false"))
	_, mint = routes.GetBotGuardInfo("a.com")
	assert.False(t, mint)

	w.handleUpdate(svc("mc-abc", "false"), svc("velocity", "true"))
	id, _ = routes.GetBotGuardInfo("a.com")
	assert.Equal(t, "", id, "not a mc-<id> Service")
}

func TestNewServerBotStore(t *testing.T) {
	t.Run("empty store address: the feature is off", func(t *testing.T) {
		s, err := NewServer(t.Context(), &Config{})
		require.NoError(t, err)
		assert.Nil(t, s.connector.bot)
	})

	t.Run("a store address without a node name is refused", func(t *testing.T) {
		_, err := NewServer(t.Context(), &Config{BotStoreAddr: "127.0.0.1:6379", BotK: 6, BotFloor: 5})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "NODE_NAME")
	})

	t.Run("an out-of-range k is refused at startup", func(t *testing.T) {
		_, err := NewServer(t.Context(), &Config{BotStoreAddr: "127.0.0.1:6379", NodeName: "n", BotK: 0.5, BotFloor: 5})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--bot-k")
	})
}

// Review M3: the API bounds the settings key at k 2-20 and floor 1-100; the
// CLI defaults are held to the same ranges.
func TestValidateBotConfigBounds(t *testing.T) {
	for _, c := range []struct {
		k     float64
		floor int
		ok    bool
	}{
		{2, 1, true}, {20, 100, true}, {6, 5, true},
		{1.99, 5, false}, {20.01, 5, false},
		{6, 0, false}, {6, 101, false},
	} {
		err := validateBotConfig(&Config{BotStoreAddr: "a:1", NodeName: "n", BotK: c.k, BotFloor: c.floor})
		if c.ok {
			assert.NoError(t, err, "k %v floor %d", c.k, c.floor)
		} else {
			assert.Error(t, err, "k %v floor %d", c.k, c.floor)
		}
	}
}

// A NaN k fails every comparison, so the bounds are written to refuse it.
func TestValidateBotConfigRefusesNaN(t *testing.T) {
	err := validateBotConfig(&Config{BotStoreAddr: "a:1", NodeName: "n", BotK: math.NaN(), BotFloor: 5})
	assert.Error(t, err)
}

// Shared attack state: this replica has seen no join for the server, but another
// replica's attack:mc-router:<id> key puts it under attack here too.
func TestBotJoinSharedAttackChallengesOnAQuietReplica(t *testing.T) {
	l := newBotLab(t, botLabOpts{mitigation: true})
	require.NoError(t, l.mr.Set("attack:mc-router:"+botID, fmt.Sprintf("%d:node-c", l.clk.now().UnixMilli())))
	l.guard.SaveForTest(t.Context())

	assertAttackKick(t, l.join(t, botSrc, intentJoin))
	assert.Equal(t, int32(0), l.dialed.Load())
}

// profileSettings is the settings key with the spec's profile defaults.
const profileSettings = `{"profiles":{
 "javaOffline":{"mitigation":true, "floor":3,"minuteFloor":10,"k":6,"quietSeconds":600},
 "javaOnline": {"mitigation":false,"floor":5,"minuteFloor":30,"k":6,"quietSeconds":600},
 "bedrock":    {"mitigation":false,"floor":3,"minuteFloor":20,"k":6,"quietSeconds":600}}}`

// warmProfiles puts profileSettings in the store, restores the server from a
// state saved past warm-up with quiet baselines, and polls (Reload), so any
// mode:<id> or pause:<id> set before applies.
func (l *botLab) warmProfiles(t *testing.T) {
	t.Helper()
	require.NoError(t, l.mr.Set("settings", profileSettings))
	saved := fmt.Sprintf(`{"fm":0,"fv":0,"sm":0,"sv":0,"saved":%d}`, l.clk.now().UnixMilli())
	require.NoError(t, l.mr.Set("state:mc-router:node-a:"+botID, saved))
	require.NoError(t, l.guard.Reload(t.Context()))
}

// pause sets the customer pause as the API writes it.
func (l *botLab) pause(t *testing.T) {
	t.Helper()
	v := fmt.Sprintf(`{"until":%d,"by":"user-1"}`, l.clk.now().Add(24*time.Hour).UnixMilli())
	require.NoError(t, l.mr.Set("pause:"+botID, v))
}

// gauge is the value of the one series of a gauge ("" when it has none).
func (l *botLab) gauge(t *testing.T, name string) string {
	t.Helper()
	mfs, err := l.reg.Gather()
	require.NoError(t, err)
	for _, mf := range mfs {
		if mf.GetName() == name && len(mf.GetMetric()) == 1 {
			return fmt.Sprint(mf.GetMetric()[0].GetGauge().GetValue())
		}
	}
	return ""
}

func src(i int) string { return fmt.Sprintf("203.0.113.%d", i) }

func TestAdmitChallengesWhenProfileFilters(t *testing.T) {
	l := newBotLab(t, botLabOpts{})
	l.warmProfiles(t)
	require.Equal(t, botguard.JavaOffline, l.guard.ProfileOf(botID))
	l.guard.ForceAttackForTest(botID)
	assertAttackKick(t, l.join(t, botSrc, intentJoin))
}

func TestAdmitPassesWhilePaused(t *testing.T) {
	l := newBotLab(t, botLabOpts{})
	l.pause(t)
	l.warmProfiles(t)
	for i := range 4 { // the 4th starts the attack inside the second
		assert.Equal(t, backendHi, l.join(t, src(i+1), intentJoin), "join %d", i+1)
	}
	assert.True(t, l.guard.UnderAttack(botID), "the attack is still tracked")
	assert.Equal(t, "1", l.gauge(t, "mc_router_bot_attack_active"))
	assert.Equal(t, "0", l.gauge(t, "mc_router_bot_filtering"))
	assert.Equal(t, 0, testutil.CollectAndCount(l.m.BotChallenge))
}

func TestAdmitOnlineServerNotFilteredByDefault(t *testing.T) {
	l := newBotLab(t, botLabOpts{})
	require.NoError(t, l.mr.Set("mode:"+botID, "online"))
	l.warmProfiles(t)
	require.Equal(t, botguard.JavaOnline, l.guard.ProfileOf(botID))
	l.guard.ForceAttackForTest(botID)
	assert.Equal(t, backendHi, l.join(t, botSrc, intentJoin))
	assert.Equal(t, 0, testutil.CollectAndCount(l.m.BotChallenge))
}

// Spec Goal 1: on a warm, quiet server the attempt that starts the attack
// (the max(floor, k/2) + 1 = 4th distinct unknown source in one second) is
// itself challenged.
func TestTriggeringAttemptIsChallenged(t *testing.T) {
	l := newBotLab(t, botLabOpts{})
	l.warmProfiles(t)
	for i := range 3 {
		assert.Equal(t, backendHi, l.join(t, src(i+1), intentJoin), "join %d", i+1)
	}
	require.False(t, l.guard.UnderAttack(botID))
	assertAttackKick(t, l.join(t, src(4), intentJoin))
	assert.Equal(t, 1.0, l.challenges("kicked"))
}

func TestKnownGoodNeverChallenged(t *testing.T) {
	l := newBotLab(t, botLabOpts{})
	l.warmProfiles(t)
	require.NoError(t, l.mr.Set("kg:"+botSrc, "other-server"))
	l.guard.ForceAttackForTest(botID)
	require.True(t, l.guard.Filtering(botID))
	assert.Equal(t, backendHi, l.join(t, botSrc, intentJoin))
	assert.Equal(t, 1.0, l.attempts("known"))
	assert.Equal(t, 0, testutil.CollectAndCount(l.m.BotChallenge))
}

// DEVIATIONS #1961: a 10-minute session that overlaps an attack mints nothing,
// so a bot that joined before the detector fired leaves without a pass.
func TestBotJoinNoMintWhenAttackDuringSession(t *testing.T) {
	l := newBotLab(t, botLabOpts{mint: true})
	conn := l.dial(t, botSrc, intentJoin)
	require.Equal(t, backendHi, reply(conn), "the session is open before the attack")
	l.guard.ForceAttackForTest(botID)
	l.clk.advance(10 * time.Minute)
	before := l.mr.CommandCount()
	require.NoError(t, conn.Close())
	require.Eventually(t, func() bool { return atomic.LoadInt32(&l.c.totalActiveConnections) == 0 },
		3*time.Second, 10*time.Millisecond, "the session ended")
	// the attack seen here stops the mint before its first store call, the record read
	assert.Never(t, func() bool { return l.mr.CommandCount() > before }, 300*time.Millisecond, 5*time.Millisecond,
		"the mint reached the store")
	assert.Equal(t, 0, testutil.CollectAndCount(l.m.KnownGoodAdded))
}

// Review I3: an attack that started and ended during the session (an admin
// clear ends it, read by the guard's own poll) still stops the mint.
func TestBotJoinNoMintWhenAnAttackEndedDuringSession(t *testing.T) {
	l := newBotLab(t, botLabOpts{mint: true})
	conn := l.dial(t, botSrc, intentJoin)
	require.Equal(t, backendHi, reply(conn), "the session is open before the attack")
	l.clk.advance(time.Minute)
	l.guard.ForceAttackForTest(botID)
	l.clk.advance(time.Minute)
	require.NoError(t, l.mr.Set("clear:"+botID, fmt.Sprint(l.clk.now().UnixMilli())))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { l.guard.Run(ctx); close(done) }()
	require.Eventually(t, func() bool { return !l.guard.UnderAttack(botID) }, 3*time.Second, 10*time.Millisecond,
		"the clear ended the attack")
	cancel()
	<-done // the guard's own store calls end here

	l.clk.advance(10 * time.Minute)
	before := l.mr.CommandCount()
	require.NoError(t, conn.Close())
	require.Eventually(t, func() bool { return atomic.LoadInt32(&l.c.totalActiveConnections) == 0 },
		3*time.Second, 10*time.Millisecond, "the session ended")
	// the attack this replica saw stops the mint before its first store call, the record read
	assert.Never(t, func() bool { return l.mr.CommandCount() > before }, 300*time.Millisecond, 5*time.Millisecond,
		"the mint reached the store")
	assert.Equal(t, 0, testutil.CollectAndCount(l.m.KnownGoodAdded))
}
