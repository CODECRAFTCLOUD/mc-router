package nethernet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/itzg/mc-router/botguard"
	"github.com/itzg/mc-router/lobby"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	sigLobbyHost = "survival.lobby.uniz.host"
	sigXUID      = "2535400000000001" // the identity fixture's default player
	lwmKey       = "lwm:" + sigServer + ":b:" + sigXUID
	lxKey        = "lx:" + sigXUID
)

// lobbyFixture is the bot fixture with the waiting lobby wired: a fake Geyser
// (a second sigBackend) as the lobby's signaling port, its Service in a
// LobbyTable, and lobby hooks on their own store client to the same miniredis.
type lobbyFixture struct {
	*botFixture
	geyser   *sigBackend
	table    *LobbyTable
	hooks    *LobbyHooks
	lm       *lobby.Metrics
	settings atomic.Pointer[botguard.LobbySettings]
	healthy  atomic.Bool
}

// newLobbyFixture: the Bedrock waiting lobby is on for every server and
// healthy, with one ready lobby pod. storeHooks wrap the lobby store's client.
func newLobbyFixture(t *testing.T, mitigation bool, storeHooks ...redis.Hook) *lobbyFixture {
	t.Helper()
	f := &lobbyFixture{botFixture: newBotFixture(t, mitigation), geyser: startSigBackend(t), table: &LobbyTable{}}
	golden := readGolden(t, "answer-bds-1.26.52.3.sdp")
	f.geyser.setAnswer(func(n int32) string { // the lobby's own pairs: ufrag 9001, 9002, ...
		return strings.Replace(golden, "a=ice-ufrag:2c69", fmt.Sprintf("a=ice-ufrag:9%03d", n), 1)
	})
	f.table.set(LobbyBackend{Java: netip.MustParseAddrPort("127.0.0.1:1"), Signal: f.geyser.addr,
		PodIPs: []netip.Addr{netip.MustParseAddr(sigPodIP)}}, true)
	c := redis.NewClient(&redis.Options{Addr: f.mr.Addr(), ContextTimeoutEnabled: true})
	for _, h := range storeHooks {
		c.AddHook(h)
	}
	t.Cleanup(func() { _ = c.Close() })
	require.NoError(t, c.Ping(t.Context()).Err())
	st, err := botguard.NewStore(c)
	require.NoError(t, err)
	st.SetTimeoutForTest(time.Second)
	f.lm = lobby.NewMetrics(prometheus.NewRegistry(), "nethernet-router", "nethernet")
	f.settings.Store(&botguard.LobbySettings{BedrockWaiting: true})
	f.healthy.Store(true)
	f.hooks = &LobbyHooks{Store: st, Metrics: f.lm, Table: f.table,
		Settings: func() botguard.LobbySettings { return *f.settings.Load() },
		Healthy:  f.healthy.Load}
	f.opts.Lobby = f.hooks
	f.publishLobby(true, "on")
	return f
}

// publishLobby publishes the server awake or asleep with the waiting-lobby
// annotation ann and its lobby name.
func (f *lobbyFixture) publishLobby(awake bool, ann string) {
	var pods []netip.Addr
	if awake {
		pods = []netip.Addr{netip.MustParseAddr(sigPodIP)}
	}
	f.routes.Upsert(sigSvc, []string{sigHost, sigLobbyHost}, Backend{ServerID: sigServer, Addr: f.backend.addr,
		PodIPs: pods, LegacyPort: sigLegacy, AsleepMOTD: sigMOTD, WaitingLobby: ann, LobbyHost: sigLobbyHost})
}

func (f *lobbyFixture) booting() {
	f.waker.result = func(int) (WakeResult, error) { return WakeResult{Booting: true}, nil }
}

// assertZeroInitialised fails when a fallback the join counted is not one
// NewMetrics creates at 0 at startup (lobby/metrics.go fallbackReasons). Call
// it before fallbacks(), which creates the series it reads.
func (f *lobbyFixture) assertZeroInitialised(t *testing.T, reason string) {
	t.Helper()
	want := testutil.CollectAndCount(lobby.NewMetrics(prometheus.NewRegistry(), "nethernet-router", "nethernet").Fallbacks)
	assert.Equal(t, want, testutil.CollectAndCount(f.lm.Fallbacks), "reason %q missing from fallbackReasons in lobby/metrics.go", reason)
}

func (f *lobbyFixture) fallbacks(reason string) float64 {
	return testutil.ToFloat64(f.lm.Fallbacks.WithLabelValues("waiting", reason))
}

func (f *lobbyFixture) routed() float64 {
	return testutil.ToFloat64(f.lm.Routes.WithLabelValues("waiting"))
}

func (f *lobbyFixture) record(t *testing.T) botguard.XUIDRecord {
	t.Helper()
	v, err := f.mr.Get(lxKey)
	require.NoError(t, err, "the XUID record exists")
	var r botguard.XUIDRecord
	require.NoError(t, json.Unmarshal([]byte(v), &r))
	return r
}

// lobbySession is the relay session the n-th Geyser answer registered.
func (f *lobbyFixture) lobbySession(n int) *relaySession {
	return f.relay.activeSession(fmt.Sprintf("9%03d:QXyz", n))
}

// assertLobbyAnswer checks a 200 rewritten to the public candidate.
func assertLobbyAnswer(t *testing.T, resp *http.Response, body string) {
	t.Helper()
	require.NotNil(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, []string{"a=candidate:1 1 udp 2122260223 82.26.104.95 19132 typ host generation 0"}, candidates(body))
}

func TestBedrockLobbyNameGoesToLobbyWhenAwake(t *testing.T) {
	f := newLobbyFixture(t, false)
	addr := f.serve(t, 19132)
	resp, body := sigDo(t, addr, sigReq{host: sigLobbyHost + ":19132", body: f.validOffer(t)})
	assertLobbyAnswer(t, resp, body)
	assert.Equal(t, int32(1), f.geyser.posts.Load(), "the offer reached the lobby's Geyser")
	assert.Equal(t, int32(0), f.backend.posts.Load(), "an awake server's lobby name never takes the awake shortcut (N-2)")
	rs := f.lobbySession(1)
	require.NotNil(t, rs)
	assert.Equal(t, sigServer, rs.s.ServerID, "N-6: counted under the target server")
	assert.True(t, rs.s.Lobby)
	assert.Equal(t, sigXUID, rs.s.XUID)
	assert.True(t, rs.s.Exempt, "a lobby-name arrival is exempt (ruling M14)")
	assert.Equal(t, netip.MustParseAddrPort(sigTarget), rs.s.Target, "the relay target is the lobby's ready pod")
	assert.True(t, f.mr.Exists(lwmKey))
	v, _ := f.mr.Get(lxKey)
	assert.JSONEq(t, `{"serverId":"65f0c0ffee","host":"survival.lobby.uniz.host","source":"127.0.0.1"}`, v)
	assert.Equal(t, 1.0, f.routed())
	assert.Equal(t, 0, f.waker.count(), "an awake server is never woken")
}

func TestBedrockMaintenanceGoesToLobbyWithoutWake(t *testing.T) {
	f := newLobbyFixture(t, false)
	f.publishLobby(false, "maintenance")
	addr := f.serve(t, 19132)
	resp, body := sigDo(t, addr, sigReq{body: f.validOffer(t)})
	assertLobbyAnswer(t, resp, body)
	assert.Equal(t, int32(1), f.geyser.posts.Load())
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, 0, f.waker.count(), "maintenance never calls the wake API")
	rs := f.lobbySession(1)
	require.NotNil(t, rs)
	assert.False(t, rs.s.Exempt, "no marker, no lobby name: not exempt")
	assert.Equal(t, sigHost, f.record(t).Host)
}

func TestBedrockHoldTimeoutHandsOffToLobby(t *testing.T) {
	f := newLobbyFixture(t, false)
	f.opts.WakeHold = 300 * time.Millisecond
	f.publishLobby(false, "on")
	f.booting()
	addr := f.serve(t, 19132)
	resp, body := sigDo(t, addr, sigReq{body: f.validOffer(t)})
	assertLobbyAnswer(t, resp, body)
	assert.Equal(t, 1, f.waker.count())
	assert.Equal(t, int32(1), f.geyser.posts.Load())
	assert.Equal(t, 1.0, testutil.ToFloat64(f.metrics.WakeHolds.WithLabelValues("timeout")))
	assert.Equal(t, 1.0, f.routed())
}

func TestBedrockHoldReadyJoinsServer(t *testing.T) {
	f := newLobbyFixture(t, false)
	f.publishLobby(false, "on")
	f.waker.result = func(int) (WakeResult, error) {
		go func() { time.Sleep(100 * time.Millisecond); f.publishLobby(true, "on") }()
		return WakeResult{Woken: true}, nil
	}
	addr := f.serve(t, 19132)
	resp, _ := sigDo(t, addr, sigReq{body: f.validOffer(t)})
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, int32(1), f.backend.posts.Load(), "a server ready in time is joined as today")
	assert.Equal(t, int32(0), f.geyser.posts.Load())
	assert.Equal(t, 1.0, testutil.ToFloat64(f.metrics.WakeHolds.WithLabelValues("ready")))
}

func TestBedrockWakeRefusedIsToday(t *testing.T) {
	f := newLobbyFixture(t, false)
	f.publishLobby(false, "on")
	f.waker.result = func(int) (WakeResult, error) { return WakeResult{Message: "no credit"}, nil }
	addr := f.serve(t, 19132)
	resp, _ := sigDo(t, addr, sigReq{body: f.validOffer(t)})
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Equal(t, int32(0), f.geyser.posts.Load())
	assert.False(t, f.mr.Exists(lwmKey))
	assert.Equal(t, 0.0, f.routed())
}

// Every lobby condition that fails gives today's behaviour, here the held
// join's 503, and counts its reason.
func TestBedrockLobbyFallbacks(t *testing.T) {
	cases := []struct {
		reason string
		setup  func(f *lobbyFixture)
	}{
		{"switch", func(f *lobbyFixture) { f.settings.Store(&botguard.LobbySettings{}) }},
		{"canary", func(f *lobbyFixture) {
			f.settings.Store(&botguard.LobbySettings{BedrockWaiting: true, Canary: "another-server"})
		}},
		{"health", func(f *lobbyFixture) { f.healthy.Store(false) }},
		{"failure_memory", func(f *lobbyFixture) { f.mr.Set("lfm:"+sigServer+":b:"+sigXUID, "1") }},
		{"loop_guard", func(f *lobbyFixture) { f.mr.Set("llc:"+sigServer+":b:"+sigXUID, "6") }},
		{"dial", func(f *lobbyFixture) { // no ready lobby pod
			f.table.set(LobbyBackend{Java: netip.MustParseAddrPort("127.0.0.1:1"), Signal: f.geyser.addr}, true)
		}},
		{"store_error", func(f *lobbyFixture) { f.mr.SetError("store down") }},
	}
	for _, c := range cases {
		t.Run(c.reason, func(t *testing.T) {
			f := newLobbyFixture(t, false)
			f.opts.WakeHold = 300 * time.Millisecond
			f.publishLobby(false, "on")
			f.booting()
			c.setup(f)
			addr := f.serve(t, 19132)
			resp, _ := sigDo(t, addr, sigReq{body: f.validOffer(t)})
			require.NotNil(t, resp)
			assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, "today's 503 after the hold")
			assert.Equal(t, int32(0), f.geyser.posts.Load())
			f.assertZeroInitialised(t, c.reason)
			assert.Equal(t, 1.0, f.fallbacks(c.reason))
			assert.Equal(t, 0.0, f.routed())
			f.mr.SetError("")
			assert.False(t, f.mr.Exists(lxKey), "no XUID record")
		})
	}
	t.Run("identity", func(t *testing.T) {
		// A join that cannot verify never reaches a hold (the wake refuses it),
		// so the identity fallback is shown on the lobby name of an awake server:
		// it then routes as the server's own host (I-8).
		f := newLobbyFixture(t, false)
		addr := f.serve(t, 19132)
		resp, _ := sigDo(t, addr, sigReq{host: sigLobbyHost, body: f.junkOffer(t)})
		require.NotNil(t, resp)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, int32(1), f.backend.posts.Load(), "the server's own host, as today")
		assert.Equal(t, int32(0), f.geyser.posts.Load())
		f.assertZeroInitialised(t, "identity")
		assert.Equal(t, 1.0, f.fallbacks("identity"))
	})
}

// failLXWrites fails every pipeline that writes the XUID record.
type failLXWrites struct{}

func (failLXWrites) DialHook(next redis.DialHook) redis.DialHook          { return next }
func (failLXWrites) ProcessHook(next redis.ProcessHook) redis.ProcessHook { return next }
func (failLXWrites) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		for _, c := range cmds {
			if args := c.Args(); c.Name() == "set" && len(args) > 1 && strings.HasPrefix(fmt.Sprint(args[1]), "lx:") {
				err := errors.New("SET lx: refused")
				for _, c := range cmds {
					c.SetErr(err)
				}
				return err
			}
		}
		return next(ctx, cmds)
	}
}

// Review focus 1: a store write that fails half-way gives today's behaviour,
// with nothing sent to Geyser and no client bytes before the fallback.
func TestBedrockLobbyRecordWriteFailsGivesToday(t *testing.T) {
	f := newLobbyFixture(t, false, failLXWrites{})
	f.opts.WakeHold = 300 * time.Millisecond
	f.publishLobby(false, "on")
	f.booting()
	addr := f.serve(t, 19132)
	resp, _ := sigDo(t, addr, sigReq{body: f.validOffer(t)})
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Equal(t, int32(0), f.geyser.posts.Load(), "nothing forwarded to Geyser")
	assert.Equal(t, 1.0, f.fallbacks("store_error"))
	assert.Nil(t, f.lobbySession(1))
}

func TestBedrockLegacyPortLobbyRecordHasNoHost(t *testing.T) {
	f := newLobbyFixture(t, false)
	f.publishLobby(false, "maintenance")
	addr := f.serve(t, sigLegacy)
	resp, body := sigDo(t, addr, sigReq{host: fmt.Sprintf("82.26.104.95:%d", sigLegacy), body: f.validOffer(t)})
	assertLobbyAnswer(t, resp, body)
	assert.Equal(t, botguard.XUIDRecord{ServerID: sigServer, Host: "", Source: "127.0.0.1"}, f.record(t))
}

// N-1: a held marker keeps the join out of the detector, nothing more.
func TestBedrockMarkerSkipsDetectorOnly(t *testing.T) {
	t.Run("not counted", func(t *testing.T) {
		f := newLobbyFixture(t, false)
		f.mr.Set(lwmKey, "1")
		addr := f.serve(t, 19132)
		resp, _ := sigDo(t, addr, sigReq{body: f.validOffer(t)})
		require.NotNil(t, resp)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, int32(1), f.backend.posts.Load(), "an awake server is joined as today")
		assert.Equal(t, 0.0, f.attempts("unknown", "host"), "join_attempts_total unchanged")
		assert.Equal(t, 0.0, f.attempts("known", "host"))
	})
	t.Run("not a pass under attack", func(t *testing.T) {
		f := newLobbyFixture(t, true)
		f.mr.Set(lwmKey, "1")
		f.bot.Guard.ForceAttackForTest(sigServer)
		addr := f.serve(t, 19132, frozen)
		resp, _ := sigDo(t, addr, sigReq{body: f.junkOffer(t)})
		require.NotNil(t, resp)
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, "still verified")
		for i := range 3 {
			resp, _ = sigDo(t, addr, sigReq{body: f.validOffer(t)})
			require.NotNil(t, resp)
			assert.Equal(t, http.StatusOK, resp.StatusCode, "join %d", i+1)
		}
		resp, _ = sigDo(t, addr, sigReq{body: f.validOffer(t)})
		require.NotNil(t, resp)
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, "still capped per account")
	})
}

func TestBedrockLobbyNameAsleepWakesInBackground(t *testing.T) {
	f := newLobbyFixture(t, false)
	f.publishLobby(false, "on")
	addr := f.serve(t, 19132)
	start := time.Now()
	resp, body := sigDo(t, addr, sigReq{host: sigLobbyHost, body: f.validOffer(t)})
	assertLobbyAnswer(t, resp, body)
	assert.Less(t, time.Since(start), time.Second, "to the lobby at once, no hold")
	require.Eventually(t, func() bool { return f.waker.count() == 1 }, 2*time.Second, 10*time.Millisecond, "one wake call")
	who, ports, _ := f.waker.seen()
	assert.Equal(t, sigXUID, who[0].XUID, "with the verified identity")
	assert.Equal(t, []int{sigLegacy}, ports)
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, 1, f.waker.count())
}

func TestBedrockLobbyNameUnderMaintenanceNeverWakes(t *testing.T) {
	f := newLobbyFixture(t, false)
	f.publishLobby(false, "maintenance")
	addr := f.serve(t, 19132)
	resp, body := sigDo(t, addr, sigReq{host: sigLobbyHost, body: f.validOffer(t)})
	assertLobbyAnswer(t, resp, body)
	time.Sleep(200 * time.Millisecond)
	assert.Equal(t, 0, f.waker.count())
}

func TestBedrockCardUnchanged(t *testing.T) {
	f := newLobbyFixture(t, false)
	addr := f.serve(t, 19132)
	resp, body := sigDo(t, addr, sigReq{method: http.MethodGet, host: sigLobbyHost})
	require.NotNil(t, resp)
	assert.Equal(t, `{"name":"awake card"}`, body, "the lobby name's card is the server's own")

	f.publishLobby(false, "on")
	resp, body = sigDo(t, addr, sigReq{method: http.MethodGet})
	require.NotNil(t, resp)
	assert.Contains(t, body, `"name":"Sleeping \"Survival\" - join to wake"`, "today's asleep card")
	host, _ := f.geyser.last()
	assert.Empty(t, host, "Geyser never sees a card request")
	assert.Equal(t, 0, f.waker.count())
}

// Ruling I4: a release transfer arrives on the server's own host and is
// routed by that host's table, never by the record's lobby-name host.
func TestBedrockReleaseToHostnameAfterLobbyNameArrival(t *testing.T) {
	f := newLobbyFixture(t, false)
	f.publishLobby(false, "on")
	addr := f.serve(t, 19132)
	resp, body := sigDo(t, addr, sigReq{host: sigLobbyHost, body: f.validOffer(t)})
	assertLobbyAnswer(t, resp, body)
	assert.Equal(t, sigLobbyHost, f.record(t).Host)
	f.relay.mu.Lock() // the lobby session ends
	f.relay.dropLocked("9001:QXyz", f.relay.byPair["9001:QXyz"])
	f.relay.mu.Unlock()

	f.publishLobby(true, "on")
	resp, _ = sigDo(t, addr, sigReq{body: f.validOffer(t)})
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, int32(1), f.backend.posts.Load(), "ready: the customer BDS")
	assert.Equal(t, int32(1), f.geyser.posts.Load(), "not the lobby")

	f.publishLobby(false, "maintenance")
	resp, body = sigDo(t, addr, sigReq{body: f.validOffer(t)})
	assertLobbyAnswer(t, resp, body)
	assert.Equal(t, int32(2), f.geyser.posts.Load(), "maintenance: the waiting lobby again")
	assert.Equal(t, sigHost, f.record(t).Host)
	rs := f.lobbySession(2)
	require.NotNil(t, rs)
	assert.True(t, rs.s.Exempt, "the marker from the first route is still held")
}

// A hold that ends while the wake API call is still out is today's 503,
// answered once by wake; it is not the hold's end after a woken or booting
// answer, so it never reaches the lobby or a second reply.
func TestBedrockWakeTimeoutDuringTheAPICallAnswersOnce(t *testing.T) {
	f := newLobbyFixture(t, false)
	f.opts.WakeHold = 300 * time.Millisecond
	f.publishLobby(false, "on")
	f.waker.hang = true
	addr := f.serve(t, 19132)
	c, err := net.Dial("tcp4", addr)
	require.NoError(t, err)
	defer c.Close()
	req, err := http.NewRequest(http.MethodPost, "http://"+sigHost+sigPostURI, strings.NewReader(f.validOffer(t)))
	require.NoError(t, err)
	require.NoError(t, req.Write(c))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	raw, _ := io.ReadAll(c) // the server closes after its answer
	assert.Equal(t, 1, strings.Count(string(raw), "HTTP/1.1 "), "one response: %q", raw)
	assert.True(t, strings.HasPrefix(string(raw), "HTTP/1.1 503"))
	assert.Equal(t, int32(0), f.geyser.posts.Load())
	assert.Equal(t, 1.0, testutil.ToFloat64(f.metrics.SignalingRequests.WithLabelValues("http", "unavailable")))
	assert.Equal(t, 1, testutil.CollectAndCount(f.metrics.SignalingRequests))
}

// The marker exempts one join of a player per minute from the detector, so a
// marker held by one account cannot hide a stream of joins.
func TestBedrockMarkerExemptsOneJoinPerMinute(t *testing.T) {
	f := newLobbyFixture(t, false)
	f.mr.Set(lwmKey, "1")
	addr := f.serve(t, 19132, frozen)
	for range 3 {
		resp, _ := sigDo(t, addr, sigReq{body: f.validOffer(t)})
		require.NotNil(t, resp)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	}
	assert.Equal(t, 2.0, f.attempts("unknown", "host"), "the first join is exempt, the next two are counted")
}

// Fix round 1, M-2: a failure after the keys are written gives them their
// 30 s grace at once.
func TestBedrockLobbyLateFailureEndsKeys(t *testing.T) {
	f := newLobbyFixture(t, false)
	f.opts.WakeHold = 300 * time.Millisecond
	f.publishLobby(false, "maintenance")
	f.geyser.setStatus(func(int32) int { return http.StatusInternalServerError })
	addr := f.serve(t, 19132)
	resp, _ := sigDo(t, addr, sigReq{body: f.validOffer(t)})
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, "today's wake path, then its 503")
	assert.Equal(t, 1.0, f.fallbacks("dial"))
	require.Eventually(t, func() bool {
		return f.mr.TTL(lwmKey) > 0 && f.mr.TTL(lwmKey) <= 30*time.Second && f.mr.TTL(lxKey) <= 30*time.Second
	}, 2*time.Second, 10*time.Millisecond, "keys cut to the grace")
}

// Fix round 1, M-3: a marker keeps a legacy join out of nothing: the
// legacy-rate counter still counts it (only the detector skips marker holders).
func TestBedrockMarkerStillCountsLegacyJoins(t *testing.T) {
	f := newLobbyFixture(t, false)
	f.mr.Set(lwmKey, "1")
	addr := f.serve(t, sigLegacy)
	resp, _ := sigDo(t, addr, sigReq{host: fmt.Sprintf("82.26.104.95:%d", sigLegacy), body: f.validOffer(t)})
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, 1.0, f.attempts("unknown", "legacy"))
}
