package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	mrserver "github.com/alicebob/miniredis/v2/server"
	"github.com/itzg/mc-router/botguard"
	"github.com/itzg/mc-router/lobby"
	"github.com/itzg/mc-router/mcproto"
	"github.com/pires/go-proxyproto"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
)

const (
	lobbyHost     = "mc.lobby.example.com"
	waitingHi     = "waiting-lobby-says-hi"
	botLobbyHi    = "bot-lobby-says-hi"
	lobbyProtocol = 772 // 1.21.8: inside 766-774
	wakeKickText  = "➜ กำลังเปิดเซิร์ฟ"
	// every lobby on, every server (contract C2)
	lobbiesOn = `{"lobby":{"javaWaiting":true,"bot":true,"javaMaxProtocol":774,"botRatePerMinute":6}}`
)

// fakeHealth stands in for a lobby's health checker. next is what the next
// check after a session's end reports (AfterNextCheck).
type fakeHealth struct {
	healthy, next atomic.Bool
	epoch         atomic.Uint64
	checks        atomic.Int32 // AfterNextCheck calls
}

func (f *fakeHealth) Healthy() bool { return f.healthy.Load() }
func (f *fakeHealth) Epoch() uint64 { return f.epoch.Load() }
func (f *fakeHealth) AfterNextCheck(context.Context) (bool, uint64) {
	f.checks.Add(1)
	return f.next.Load(), f.epoch.Load()
}

// flipUnhealthy is a healthy-to-unhealthy transition, as the checker counts it.
func (f *fakeHealth) flipUnhealthy() {
	f.healthy.Store(false)
	f.epoch.Add(1)
}

type lobbyArrival struct {
	src  string // the PROXY header's source address
	data []byte // the handshake and Login Start frames as received
}

// fakeLobby is a lobby Velocity: it reads the PROXY header, the handshake and
// the Login Start, greets with a login Disconnect carrying greet, sends extra
// bytes, waits on hold (when set), then closes.
type fakeLobby struct {
	ln       net.Listener
	greet    string
	extra    atomic.Int64
	hold     chan struct{}
	arrivals chan lobbyArrival
	open     atomic.Int32 // connections not yet closed
}

func newFakeLobby(t *testing.T, greet string) *fakeLobby {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	f := &fakeLobby{ln: ln, greet: greet, arrivals: make(chan lobbyArrival, 16)}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			f.open.Add(1)
			go f.serve(conn)
		}
	}()
	return f
}

func (f *fakeLobby) addr() netip.AddrPort { return netip.MustParseAddrPort(f.ln.Addr().String()) }

func (f *fakeLobby) serve(conn net.Conn) {
	defer f.open.Add(-1)
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	pc := proxyproto.NewConn(conn)
	var a lobbyArrival
	if h := pc.ProxyHeader(); h != nil && h.SourceAddr != nil {
		a.src = h.SourceAddr.(*net.TCPAddr).IP.String()
	}
	var rec bytes.Buffer
	tee := io.TeeReader(pc, &rec)
	for range 2 { // the handshake, the Login Start
		if _, err := mcproto.ReadFrame(tee, conn.RemoteAddr()); err != nil {
			break
		}
	}
	a.data = rec.Bytes()
	f.arrivals <- a
	if len(a.data) == 0 {
		return
	}
	_ = mcproto.WriteLoginDisconnect(pc, `{"text":"`+f.greet+`"}`)
	if n := f.extra.Load(); n > 0 {
		_, _ = pc.Write(make([]byte, n))
	}
	if f.hold != nil {
		<-f.hold
	}
	_ = conn.(*net.TCPConn).CloseWrite()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.Copy(io.Discard, pc)
}

// arrival waits for the lobby's next connection.
func (f *fakeLobby) arrival(t *testing.T) lobbyArrival {
	t.Helper()
	select {
	case a := <-f.arrivals:
		return a
	case <-time.After(3 * time.Second):
		t.Fatal("the lobby got no connection")
		return lobbyArrival{}
	}
}

func (f *fakeLobby) assertNoArrival(t *testing.T) {
	t.Helper()
	select {
	case a := <-f.arrivals:
		t.Fatalf("the lobby got a connection: %q", a.data)
	case <-time.After(200 * time.Millisecond):
	}
}

type lobbyLabOpts struct {
	bot        botLabOpts
	annotation string // uniz.host/waitingLobby; "" means "on", "-" none
	noWaker    bool   // the route has no waker (a maintenance lock)
	settings   string // the settings key; "" means lobbiesOn
}

type lobbyLab struct {
	*botLab
	waiting, botLobby *fakeLobby
	waitingH, botH    *fakeHealth
	lm                *lobby.Metrics
	lobbies           *Lobbies
}

// newLobbyLab is newBotLab with the server's lobby name routed, both lobby
// Services found, both lobbies healthy and the settings key read.
func newLobbyLab(t *testing.T, o lobbyLabOpts) *lobbyLab {
	t.Helper()
	l := &lobbyLab{botLab: newBotLab(t, o.bot)}
	l.protocol = lobbyProtocol
	waker := l.waker
	if o.noWaker {
		waker = nil
	}
	ann := o.annotation
	switch ann {
	case "":
		ann = "on"
	case "-":
		ann = ""
	}
	for _, h := range []string{botHost, lobbyHost} {
		l.routes.CreateMapping(h, l.backend, l.target, waker, nil, "", "")
		l.routes.SetKnownGoodMint(h, o.bot.mint)
		l.routes.SetLobby(h, ann, h == lobbyHost)
	}

	l.waiting, l.botLobby = newFakeLobby(t, waitingHi), newFakeLobby(t, botLobbyHi)
	l.lobbies = NewLobbies("uniz-lobby-velocity", "uniz-lobby-bot-velocity")
	l.setLobbyAddr("uniz-lobby-velocity", l.waiting.addr())
	l.setLobbyAddr("uniz-lobby-bot-velocity", l.botLobby.addr())
	l.waitingH, l.botH = &fakeHealth{}, &fakeHealth{}
	l.waitingH.healthy.Store(true)
	l.botH.healthy.Store(true)
	l.lm = lobby.NewMetrics(l.reg, "mc-router", "mc_router")
	l.c.UseLobbies(l.lobbies, l.lm, l.waitingH, l.botH)

	settings := o.settings
	if settings == "" {
		settings = lobbiesOn
	}
	require.NoError(t, l.mr.Set("settings", settings))
	require.NoError(t, l.guard.Reload(t.Context()))
	return l
}

func (l *lobbyLab) setLobbyAddr(service string, a netip.AddrPort) {
	svc := &v1.Service{}
	svc.Name, svc.Namespace = service, "game"
	svc.Spec.ClusterIP = a.Addr().String()
	svc.Spec.Ports = []v1.ServicePort{{Name: "minecraft", Port: int32(a.Port())}}
	l.lobbies.observe(svc)
}

// joinOn is one attempt as name on host; it returns what the client was told.
func (l *lobbyLab) joinOn(t *testing.T, host string, intent mcproto.State, name string) string {
	t.Helper()
	old := l.host
	l.host = host
	conn := l.dialAs(t, botSrc, intent, name)
	l.host = old
	defer conn.Close()
	return reply(conn)
}

// assertZeroInitialised fails when a fallback the join counted is not one
// NewMetrics creates at 0 at startup (lobby/metrics.go fallbackReasons). Call
// it before fallbacks(), which creates the series it reads.
func (l *lobbyLab) assertZeroInitialised(t *testing.T, reason string) {
	t.Helper()
	want := testutil.CollectAndCount(lobby.NewMetrics(prometheus.NewRegistry(), "mc-router", "mc_router").Fallbacks)
	assert.Equal(t, want, testutil.CollectAndCount(l.lm.Fallbacks), "reason %q missing from fallbackReasons in lobby/metrics.go", reason)
}

func (l *lobbyLab) fallbacks(lobbyName, reason string) float64 {
	return testutil.ToFloat64(l.lm.Fallbacks.WithLabelValues(lobbyName, reason))
}

func (l *lobbyLab) woken() bool {
	select {
	case <-l.woke:
		return true
	case <-time.After(time.Second):
		return false
	}
}

func pkOf(name string) string { return botguard.JavaPlayerKey(botSrc, name) }

// lobbyKeys records every lobby key a command touches.
func lobbyKeys(mr *miniredis.Miniredis) func() []string {
	var mu sync.Mutex
	var seen []string
	mr.Server().SetPreHook(func(_ *mrserver.Peer, cmd string, args ...string) bool {
		mu.Lock()
		defer mu.Unlock()
		for _, a := range args {
			for _, p := range []string{"lfm:", "llc:", "lwm:", "lbm:", "lbr:"} {
				if strings.HasPrefix(a, p) {
					seen = append(seen, cmd+" "+a)
				}
			}
		}
		return false
	})
	return func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), seen...) }
}

// failSetOf makes SET (and only SET) of keys with prefix answer an error.
func failSetOf(mr *miniredis.Miniredis, prefix string) {
	mr.Server().SetPreHook(func(p *mrserver.Peer, cmd string, args ...string) bool {
		if strings.EqualFold(cmd, "SET") && len(args) > 0 && strings.HasPrefix(args[0], prefix) {
			p.WriteError("ERR injected")
			return true
		}
		return false
	})
}

func TestChallengedSourceGoesToBotLobby(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{mitigation: true}})
	l.guard.ForceAttackForTest(botID)

	got := l.joinOn(t, botHost, intentJoin, "steve")
	assert.Equal(t, botLobbyHi, got, "no kick text: the bot lobby answered")
	a := l.botLobby.arrival(t)
	assert.Equal(t, botSrc, a.src, "a PROXY header with the client's address")
	assert.Equal(t, append(l.handshake(intentJoin), l.afterHandshake(intentJoin, "steve")...), a.data,
		"the original handshake")
	assert.True(t, l.mr.Exists("lbm:"+botID+":"+botSrc+":steve"))
	assert.Equal(t, 1.0, l.challenges("bot_lobby"))
	assert.Equal(t, 0.0, l.challenges("kicked"))
	assert.Equal(t, 1.0, testutil.ToFloat64(l.lm.Routes.WithLabelValues("bot")))
	assert.Equal(t, int32(0), l.dialed.Load(), "the customer's backend is never dialled")
}

// N-9: the bot lobby every time until a pass, unlike today's 5 s rejoin.
func TestBotLobbyEveryTimeUntilPass(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{mitigation: true}})
	l.guard.ForceAttackForTest(botID)

	assert.Equal(t, botLobbyHi, l.joinOn(t, botHost, intentJoin, "steve"))
	l.clk.advance(6 * time.Second)
	assert.Equal(t, botLobbyHi, l.joinOn(t, botHost, intentJoin, "steve"), "6 s later: the bot lobby again")

	pass, _ := json.Marshal(map[string]int64{"first": 1, "last": 1, "passUntil": l.clk.now().Add(10 * time.Minute).UnixMilli()})
	require.NoError(t, l.mr.Set("rj:"+botID+":"+botSrc, string(pass)))
	assert.Equal(t, backendHi, l.joinOn(t, botHost, intentJoin, "steve"), "a held pass reaches the server")
	assert.Equal(t, 1.0, l.challenges("passed"))
}

func TestBotLobbyOffGivesTodaysChallenge(t *testing.T) {
	cases := map[string]struct {
		settings string
		setup    func(l *lobbyLab)
		reason   string
		joins    int // the last one is checked
	}{
		"switch off":      {settings: `{"lobby":{"javaWaiting":true,"javaMaxProtocol":774,"botRatePerMinute":6}}`, reason: "switch", joins: 1},
		"outside canary":  {settings: `{"lobby":{"bot":true,"javaMaxProtocol":774,"botRatePerMinute":6,"canaryServerIds":["other"]}}`, reason: "canary", joins: 1},
		"unhealthy":       {setup: func(l *lobbyLab) { l.botH.flipUnhealthy() }, reason: "health", joins: 1},
		"rate limit":      {settings: `{"lobby":{"bot":true,"javaMaxProtocol":774,"botRatePerMinute":1}}`, reason: "rate_limit", joins: 2},
		"lbm write fails": {setup: func(l *lobbyLab) { failSetOf(l.mr, "lbm:") }, reason: "store_error", joins: 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{mitigation: true}, settings: tc.settings})
			if tc.setup != nil {
				tc.setup(l)
			}
			l.guard.ForceAttackForTest(botID)
			for i := 1; i < tc.joins; i++ {
				assert.Equal(t, botLobbyHi, l.joinOn(t, botHost, intentJoin, fmt.Sprint("p", i)))
			}
			assertAttackKick(t, l.joinOn(t, botHost, intentJoin, "steve"))
			assert.Equal(t, 1.0, l.challenges("kicked"))
			l.assertZeroInitialised(t, tc.reason)
			want := 1.0
			if tc.reason == "switch" || tc.reason == "canary" {
				want = 0 // not a fallback for the bot lobby (M-2 ruling)
			}
			assert.Equal(t, want, l.fallbacks("bot", tc.reason))
		})
	}
}

// N-1: the waiting marker keeps a join out of the detector; it is not a pass.
func TestWaitingMarkerSkipsTheDetector(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{mitigation: true, asleep: true},
		settings: `{"lobby":{"javaWaiting":true,"javaMaxProtocol":774}}`})
	require.NoError(t, l.mr.Set("lwm:"+botID+":"+pkOf("steve"), "1"))

	l.joinOn(t, botHost, intentJoin, "steve")
	assert.Equal(t, 0, testutil.CollectAndCount(l.m.JoinAttempts), "not counted")

	l.guard.ForceAttackForTest(botID)
	l.clk.advance(time.Minute) // one exempt join per minute (#1990)
	assertAttackKick(t, l.joinOn(t, botHost, intentJoin, "steve"))
	assert.Equal(t, 0, testutil.CollectAndCount(l.m.JoinAttempts), "still not counted")
}

// I-2 (#1990): a held marker exempts one join per player and server per minute
// on this replica; later joins are counted as today.
func TestWaitingMarkerExemptsOneJoinPerMinute(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{mitigation: true, asleep: true},
		settings: `{"lobby":{"javaWaiting":true,"javaMaxProtocol":774}}`})
	for _, n := range []string{"steve", "alex"} {
		require.NoError(t, l.mr.Set("lwm:"+botID+":"+pkOf(n), "1"))
	}

	l.joinOn(t, botHost, intentJoin, "steve")
	assert.Equal(t, 0.0, l.attempts("unknown"), "the first join is exempt")
	l.joinOn(t, botHost, intentJoin, "steve")
	l.joinOn(t, botHost, intentJoin, "steve")
	assert.Equal(t, 2.0, l.attempts("unknown"), "later joins in the minute are counted")
	l.joinOn(t, botHost, intentJoin, "alex")
	assert.Equal(t, 2.0, l.attempts("unknown"), "another player's own exempt join")

	l.clk.advance(time.Minute)
	l.joinOn(t, botHost, intentJoin, "steve")
	assert.Equal(t, 2.0, l.attempts("unknown"), "a new minute, a new exempt join")
}

func TestAsleepArmedJoinGoesToWaitingLobbyAndWakes(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{asleep: true}})
	l.routes.SetWakeConfig(botHost, "", []string{"steve"})

	assert.Equal(t, waitingHi, l.joinOn(t, botHost, intentJoin, "steve"))
	a := l.waiting.arrival(t)
	assert.Equal(t, botSrc, a.src)
	assert.Equal(t, append(l.handshake(intentJoin), l.afterHandshake(intentJoin, "steve")...), a.data)
	assert.True(t, l.woken(), "the wake fired as today")
	assert.True(t, l.mr.Exists("lwm:"+botID+":"+pkOf("steve")))
	assert.True(t, l.mr.Exists("llc:"+botID+":"+pkOf("steve")))
	assert.Equal(t, 1.0, testutil.ToFloat64(l.lm.Routes.WithLabelValues("waiting")))
}

func TestMaintenanceJoinGoesToWaitingLobbyWithoutWake(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{asleep: true}, annotation: "maintenance", noWaker: true})
	assert.Equal(t, waitingHi, l.joinOn(t, botHost, intentJoin, "steve"))
	l.waiting.arrival(t)
	assert.False(t, l.woken())
}

// N-m5: a hand lock can sit on a running server.
func TestAwakeBeatsMaintenance(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{annotation: "maintenance", noWaker: true})
	assert.Equal(t, backendHi, l.joinOn(t, botHost, intentJoin, "steve"))
	l.waiting.assertNoArrival(t)
}

// N-2: the lobby name goes to the waiting lobby even while the server is up.
func TestLobbyNameNeverTakesAwakeShortcut(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{})
	assert.Equal(t, waitingHi, l.joinOn(t, lobbyHost, intentJoin, "steve"))
	l.waiting.arrival(t)
	assert.Equal(t, int32(0), l.accepted.Load(), "the customer server got no session")
	assert.Equal(t, 0, len(l.woke), "no wake")
}

// I-8: with the waiting lobby off, the lobby name is the server's own host.
func TestLobbyNameFallsBackToOwnHost(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{asleep: true}, settings: `{"lobby":{"bot":true,"javaMaxProtocol":774,"botRatePerMinute":6}}`})
	assert.Contains(t, l.joinOn(t, lobbyHost, intentJoin, "steve"), wakeKickText)
	assert.True(t, l.woken())
	l.waiting.assertNoArrival(t)
}

func TestWaitingLobbyFallbacks(t *testing.T) {
	cases := map[string]struct {
		o      lobbyLabOpts
		setup  func(l *lobbyLab)
		name   string
		reason string
	}{
		"protocol 765":                   {setup: func(l *lobbyLab) { l.protocol = 765 }, reason: "version"},
		"protocol above javaMaxProtocol": {setup: func(l *lobbyLab) { l.protocol = 775 }, reason: "version"},
		"unhealthy":                      {setup: func(l *lobbyLab) { l.waitingH.flipUnhealthy() }, reason: "health"},
		"untrusted source":               {o: lobbyLabOpts{bot: botLabOpts{untrusted: true}}, reason: "source"},
		"empty name":                     {name: "-", reason: "name"},
		"failure memory held": {setup: func(l *lobbyLab) {
			require.NoError(t, l.mr.Set("lfm:"+botID+":"+pkOf("steve"), "1"))
		}, reason: "failure_memory"},
		"loop count above 6": {setup: func(l *lobbyLab) {
			require.NoError(t, l.mr.Set("llc:"+botID+":"+pkOf("steve"), "6"))
		}, reason: "loop_guard"},
		"store closed": {setup: func(l *lobbyLab) {
			l.store.SetTimeoutForTest(50 * time.Millisecond) // prod's is 20 ms; each call fails at its budget
			l.mr.Close()
		}, reason: "store_error"},
		"lobby dial refused": {setup: func(l *lobbyLab) { l.setLobbyAddr("uniz-lobby-velocity", netip.MustParseAddrPort("127.0.0.1:1")) }, reason: "dial"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tc.o.bot.asleep = true
			l := newLobbyLab(t, tc.o)
			if tc.setup != nil {
				tc.setup(l)
			}
			player := "steve"
			if tc.name == "-" {
				player = ""
			}
			assert.Contains(t, l.joinOn(t, botHost, intentJoin, player), wakeKickText, "today's wake kick")
			assert.True(t, l.woken(), "today's wake")
			l.assertZeroInitialised(t, tc.reason)
			assert.Equal(t, 1.0, l.fallbacks("waiting", tc.reason))
			assert.Equal(t, 0.0, testutil.ToFloat64(l.lm.Routes.WithLabelValues("waiting")))
			l.waiting.assertNoArrival(t)
		})
	}
}

// I-12: the loop guard ends a ping-pong after the limit.
func TestLoopGuardTripsAfterLimit(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{asleep: true}})
	require.NoError(t, l.mr.Set("llc:"+botID+":"+pkOf("steve"), "5"))

	assert.Equal(t, waitingHi, l.joinOn(t, botHost, intentJoin, "steve"), "the 6th route")
	l.waiting.arrival(t)
	assert.Contains(t, l.joinOn(t, botHost, intentJoin, "steve"), wakeKickText, "the 7th: today's")
	assert.Equal(t, 1.0, l.fallbacks("waiting", "loop_guard"))
}

// Review focus 1: the loop count written, then the marker write fails.
func TestWaitingLobbyMarkerWriteFailsGivesToday(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{asleep: true}})
	failSetOf(l.mr, "lwm:")

	assert.Contains(t, l.joinOn(t, botHost, intentJoin, "steve"), wakeKickText)
	assert.Equal(t, 1.0, l.fallbacks("waiting", "store_error"))
	assert.Eventually(t, func() bool { return l.waiting.open.Load() == 0 }, 2*time.Second, 10*time.Millisecond,
		"no lobby connection left open")
}

// Review focus 2: two players behind one address.
func TestLobbyKeysArePerPlayerNotPerSource(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{asleep: true}})
	require.NoError(t, l.mr.Set("lfm:"+botID+":"+pkOf("alex"), "1"))

	assert.Contains(t, l.joinOn(t, botHost, intentJoin, "alex"), wakeKickText, "alex failed before")
	assert.Equal(t, waitingHi, l.joinOn(t, botHost, intentJoin, "steve"), "steve is not alex")
}

func TestStatusPingUntouched(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{})
	before := l.mr.CommandCount()
	assert.Equal(t, backendHi, l.joinOn(t, botHost, intentPing, ""))
	assert.Equal(t, before, l.mr.CommandCount(), "no store call")
	l.waiting.assertNoArrival(t)
}

func TestModdedServerWithoutAnnotationIsToday(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{asleep: true}, annotation: "-"})
	keys := lobbyKeys(l.mr)
	assert.Contains(t, l.joinOn(t, botHost, intentJoin, "steve"), wakeKickText)
	assert.Empty(t, keys(), "no lobby key read or written")
	// Every fallback series exists from startup at 0 (alerts): none may move.
	reg := prometheus.NewRegistry()
	require.NoError(t, reg.Register(l.lm.Fallbacks))
	mfs, err := reg.Gather()
	require.NoError(t, err)
	total := 0.0
	for _, mf := range mfs {
		for _, m := range mf.GetMetric() {
			total += m.GetCounter().GetValue()
		}
	}
	assert.Zero(t, total, "no fallback counted")
}

// Ruling R-4: a challenged join on an unannotated route (a CurseForge modpack)
// still gets today's challenge, whatever the lobby switches say.
func TestUnannotatedChallengedJoinKeepsTodaysChallenge(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{mitigation: true}, annotation: "-"})
	l.guard.ForceAttackForTest(botID)
	assertAttackKick(t, l.joinOn(t, botHost, intentJoin, "steve"))
	l.botLobby.assertNoArrival(t)
	assert.Equal(t, int32(0), l.dialed.Load())
}

// Ruling R-6: a challenged join on an annotated route costs the customer's
// backend no dial, not even the lobby table's probe.
func TestChallengedJoinOnAnnotatedRouteDialsNothing(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{mitigation: true},
		settings: `{"lobby":{"javaWaiting":true,"javaMaxProtocol":774}}`})
	l.guard.ForceAttackForTest(botID)
	assertAttackKick(t, l.joinOn(t, botHost, intentJoin, "steve"))
	assert.Equal(t, int32(0), l.dialed.Load())
	assert.Equal(t, 0.0, l.fallbacks("bot", "switch"), "a bot lobby that is off is not a fallback (M-2 ruling)")
}

// Ruling R-4: the join switch handles every Route value.
func TestJoinRouteEveryValue(t *testing.T) {
	cases := []struct {
		route lobby.Route
		want  string // the client's reply; "" = left to today's code
		cont  bool   // proceed with today's code
	}{
		{lobby.Today, "", true},
		{lobby.Customer, "", true},
		{lobby.Waiting, waitingHi, false},
		{lobby.Bot, botLobbyHi, false},
		{lobby.DenyKick, "คุณไม่มีสิทธิ์ปลุกเซิร์ฟนี้", false},
		{lobby.Challenge, "⚔ เซิร์ฟนี้กำลังถูกโจมตีด้วยบอท", false},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprint(tc.route), func(t *testing.T) {
			l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{mitigation: true}})
			l.guard.ForceAttackForTest(botID)
			client, front := tcpPair(t)
			hs := append(l.handshake(intentJoin), l.afterHandshake(intentJoin, "steve")...)
			j := &join{front: front, clientAddr: &net.TCPAddr{IP: net.ParseIP(botSrc), Port: 40000},
				preRead: bytes.NewReader(hs), serverAddress: botHost, resolvedHost: botHost,
				player: &PlayerInfo{Name: "steve"}, intent: intentJoin, protocol: lobbyProtocol,
				serverID: botID, src: botSrc, srcOK: true, name: "steve", waker: l.waker,
				scalingTarget: l.target, backendHostPort: l.backend, annotation: "on", hs: hs}
			type result struct{ cont, handedOver bool }
			done := make(chan result, 1)
			go func() {
				cont, ho := l.c.dispatch(j, tc.route, false)
				done <- result{cont, ho}
				_ = front.Close()
			}()
			got := reply(client)
			r := <-done
			assert.Equal(t, tc.cont, r.cont)
			assert.False(t, r.handedOver)
			if tc.want == "" {
				assert.Empty(t, got)
			} else {
				assert.Contains(t, got, tc.want)
			}
		})
	}
}

// storeLog records every store command as "CMD firstArg" and answers an error
// to the rj: MGETs whose 1-based number is in failRj.
func storeLog(mr *miniredis.Miniredis, failRj ...int) func() []string {
	var mu sync.Mutex
	var seen []string
	rj := 0
	mr.Server().SetPreHook(func(p *mrserver.Peer, cmd string, args ...string) bool {
		mu.Lock()
		defer mu.Unlock()
		first := ""
		if len(args) > 0 {
			first = args[0]
		}
		seen = append(seen, strings.ToUpper(cmd)+" "+first)
		if strings.EqualFold(cmd, "MGET") && strings.HasPrefix(first, "rj:") {
			rj++
			if slices.Contains(failRj, rj) {
				p.WriteError("ERR injected")
				return true
			}
		}
		return false
	})
	return func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), seen...) }
}

func rjReads(log []string) int {
	n := 0
	for _, c := range log {
		if strings.HasPrefix(c, "MGET rj:") {
			n++
		}
	}
	return n
}

// I-1, N-1: with every lobby off, a challenged join reads the rejoin state
// once, inside today's challenge, as base 890357f did; an error injected on a
// second read never fires, so the join gets the attack kick. With the waiting
// lobby on, the pass read comes first, and its error is today's challenge.
func TestChallengedJoinRejoinReads(t *testing.T) {
	cases := map[string]struct {
		o           lobbyLabOpts
		fail, reads int // the rj: read that errors, and the reads made
	}{
		"unannotated":             {o: lobbyLabOpts{annotation: "-"}, fail: 2, reads: 1},
		"annotated, every off":    {o: lobbyLabOpts{settings: `{"lobby":{}}`}, fail: 2, reads: 1},
		"annotated, waiting only": {o: lobbyLabOpts{settings: `{"lobby":{"javaWaiting":true,"javaMaxProtocol":774}}`}, fail: 1, reads: 2},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			o := tc.o
			o.bot = botLabOpts{mitigation: true}
			l := newLobbyLab(t, o)
			l.guard.ForceAttackForTest(botID)
			log := storeLog(l.mr, tc.fail)
			assertAttackKick(t, l.joinOn(t, botHost, intentJoin, "steve"))
			assert.Equal(t, tc.reads, rjReads(log()), "rejoin reads: %v", log())
			assert.Equal(t, int32(0), l.dialed.Load(), "the bot never reaches the customer's backend")
			assert.Equal(t, 1.0, l.challenges("kicked"))
		})
	}
}

// I-1: a failed pass read while the bot lobby could take the join runs today's
// challenge: never an admit, never the bot lobby.
func TestPassReadErrorRunsTodaysChallenge(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{mitigation: true}})
	l.guard.ForceAttackForTest(botID)
	log := storeLog(l.mr, 1)
	assertAttackKick(t, l.joinOn(t, botHost, intentJoin, "steve"))
	assert.Equal(t, 2, rjReads(log()), "the failed pass read, then today's challenge: %v", log())
	l.botLobby.assertNoArrival(t)
	assert.Equal(t, int32(0), l.dialed.Load())
	assert.Equal(t, 1.0, l.challenges("kicked"))
	assert.Equal(t, 0.0, l.challenges("store_error"), "the pass read's error is not the challenge's")
}

// M-10: with every lobby switch off, an annotated route makes the same
// backend dials and store commands as an unannotated one, whatever the join.
func TestAnnotatedRouteWithEverySwitchOffIsToday(t *testing.T) {
	const off = `{"lobby":{"javaWaiting":false,"bot":false,"javaMaxProtocol":774,"botRatePerMinute":6}}`
	cases := map[string]struct {
		asleep, attack bool
	}{
		"awake":            {},
		"asleep":           {asleep: true},
		"under attack":     {attack: true},
		"asleep, attacked": {asleep: true, attack: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			run := func(annotation string) (reply string, dialed int32, log func() []string) {
				l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{mitigation: true, asleep: tc.asleep},
					annotation: annotation, settings: off})
				if tc.attack {
					l.guard.ForceAttackForTest(botID)
				}
				log = storeLog(l.mr)
				reply = l.joinOn(t, botHost, intentJoin, "steve")
				l.botLobby.assertNoArrival(t)
				l.waiting.assertNoArrival(t)
				return reply, l.dialed.Load(), log
			}
			todayReply, todayDials, todayLog := run("-")
			reply, dials, log := run("on")
			assert.Equal(t, todayReply, reply)
			assert.Equal(t, todayDials, dials, "backend dials")
			sorted := func(f func() []string) []string { s := f(); slices.Sort(s); return s }
			assert.EventuallyWithT(t, func(c *assert.CollectT) { // the rejoin write is asynchronous
				assert.Equal(c, sorted(todayLog), sorted(log))
			}, 2*time.Second, 20*time.Millisecond)
		})
	}
}

// N-1: under attack, a pass holder on a route whose Java waiting lobby is on
// and bot lobby off is admitted, so it takes the waiting lobby as any player.
func TestPassHolderUnderAttackGoesToWaitingLobby(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{mitigation: true, asleep: true},
		settings: `{"lobby":{"javaWaiting":true,"javaMaxProtocol":774}}`})
	l.routes.SetWakeConfig(botHost, "", []string{"steve"})
	l.guard.ForceAttackForTest(botID)
	pass, _ := json.Marshal(map[string]int64{"first": 1, "last": 1, "passUntil": l.clk.now().Add(10 * time.Minute).UnixMilli()})
	require.NoError(t, l.mr.Set("rj:"+botID+":"+botSrc, string(pass)))

	assert.Equal(t, waitingHi, l.joinOn(t, botHost, intentJoin, "steve"))
	assert.True(t, l.woken())
	assert.Equal(t, 1.0, l.challenges("passed"))
}

// R2-1: with only the bot lobby on, a pass holder under attack reaches the
// server: the pass is read because the bot lobby could take the join.
func TestPassHolderUnderAttackSkipsBotLobby(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{mitigation: true},
		settings: `{"lobby":{"bot":true,"javaMaxProtocol":774,"botRatePerMinute":6}}`})
	l.guard.ForceAttackForTest(botID)
	pass, _ := json.Marshal(map[string]int64{"first": 1, "last": 1, "passUntil": l.clk.now().Add(10 * time.Minute).UnixMilli()})
	require.NoError(t, l.mr.Set("rj:"+botID+":"+botSrc, string(pass)))

	assert.Equal(t, backendHi, l.joinOn(t, botHost, intentJoin, "steve"))
	l.botLobby.assertNoArrival(t)
	assert.Equal(t, 1.0, l.challenges("passed"))
}
