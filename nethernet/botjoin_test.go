package nethernet

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/itzg/mc-router/botguard"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type botFixture struct {
	*sigFixture
	bot *BotJoin
	mr  *miniredis.Miniredis
	reg *prometheus.Registry
}

// newBotFixture is newSigFixture with bot-join protection on a miniredis
// store, its relay counting into the fixture's metrics. The guard is not run:
// tests put a server under attack with ForceAttackForTest.
func newBotFixture(t *testing.T, mitigation bool) *botFixture {
	t.Helper()
	f := newSigFixture(t)
	mr := miniredis.RunT(t)
	c := redis.NewClient(&redis.Options{Addr: mr.Addr(), ContextTimeoutEnabled: true})
	t.Cleanup(func() { _ = c.Close() })
	require.NoError(t, c.Ping(t.Context()).Err()) // dialled before the store's budget applies
	st, err := botguard.NewStore(c)
	require.NoError(t, err)
	st.SetTimeoutForTest(time.Second)
	reg := prometheus.NewRegistry()
	m := botguard.NewMetrics(reg, "nethernet", true)
	g := botguard.New(botguard.Config{Router: "nethernet", Node: "node-a",
		Defaults: botguard.Settings{K: 6, Floor: 5, BedrockMitigation: mitigation}}, st, m)
	bot := NewBotJoin(g, st, m, f.routes)
	f.routes.SetTracker(g) // as main wires it

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	opt := defaultOpts(f.metrics)
	opt.Bot = bot
	f.relay, err = NewRelay(conn, NewMemoryRegistry(), nil, opt)
	require.NoError(t, err)
	f.opts.Relay, f.opts.Bot = f.relay, bot
	return &botFixture{sigFixture: f, bot: bot, mr: mr, reg: reg}
}

// run starts the bot-join workers (the shadow pool and the guard) for the test.
func (f *botFixture) run(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.bot.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

// mint republishes the awake route with its Mint annotation on or off.
func (f *botFixture) mint(on bool) {
	f.routes.Upsert(sigSvc, []string{sigHost}, Backend{ServerID: sigServer, Addr: f.backend.addr,
		PodIPs: []netip.Addr{netip.MustParseAddr(sigPodIP)}, LegacyPort: sigLegacy, AsleepMOTD: sigMOTD, Mint: on})
}

func (f *botFixture) attempts(source, entrance string) float64 {
	return testutil.ToFloat64(f.bot.Metrics.JoinAttempts.WithLabelValues(sigServer, source, entrance))
}

// frozen pins the signal server's clock, so XUID counts never straddle a minute.
func frozen(s *SignalServer) {
	at := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return at }
}

func (f *botFixture) junkOffer(t *testing.T) string {
	return identLineRE.ReplaceAllString(f.validOffer(t), "a=identity:bm90LWEtdG9rZW4=\r")
}

func TestBotJoinBedrockUnverifiedUnderAttackGets403(t *testing.T) {
	f := newBotFixture(t, true)
	f.bot.Guard.ForceAttackForTest(sigServer)
	addr := f.serve(t, 19132)
	resp, _ := sigDo(t, addr, sigReq{body: f.junkOffer(t)})
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Equal(t, int32(0), f.backend.posts.Load(), "a refused join never reaches BDS")
	assert.Nil(t, f.relay.activeSession("2c69:QXyz"))
	assert.Equal(t, 1.0, f.attempts("unknown", "host"))
}

func TestBotJoinBedrockXUIDCapGives503(t *testing.T) {
	f := newBotFixture(t, true)
	f.bot.Guard.ForceAttackForTest(sigServer)
	addr := f.serve(t, 19132, frozen)
	offer := f.offerFor(t, "2535400000000042")
	for i := range 3 {
		resp, _ := sigDo(t, addr, sigReq{body: offer})
		require.NotNil(t, resp)
		assert.Equal(t, http.StatusOK, resp.StatusCode, "verified join %d of 3 in the minute", i+1)
	}
	resp, _ := sigDo(t, addr, sigReq{body: offer})
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, "a 4th join of one account in the minute")
	assert.Equal(t, int32(3), f.backend.posts.Load())

	resp, _ = sigDo(t, addr, sigReq{body: f.offerFor(t, "2535400000000043")})
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "another account has its own cap")
}

// CGNAT: a known-good address is shared, so it still has to prove an account.
func TestBotJoinBedrockKnownGoodStillVerified(t *testing.T) {
	f := newBotFixture(t, true)
	f.opts.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	f.mr.Set("kg:203.0.113.7", "other-server")
	f.bot.Guard.ForceAttackForTest(sigServer)
	addr := f.serve(t, 19132)

	resp, _ := sigDo(t, addr, sigReq{body: f.junkOffer(t), proxySrc: "203.0.113.7"})
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	resp, _ = sigDo(t, addr, sigReq{body: f.validOffer(t), proxySrc: "203.0.113.7"})
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, 2.0, f.attempts("known", "host"))
	assert.Equal(t, 0.0, f.attempts("unknown", "host"))
}

func TestBotJoinBedrockNoKeysLetsThrough(t *testing.T) {
	f := newBotFixture(t, true)
	f.ident.jwks.down.Store(true) // no signing keys were ever loaded
	f.bot.Guard.ForceAttackForTest(sigServer)
	addr := f.serve(t, 19132)
	resp, _ := sigDo(t, addr, sigReq{body: f.validOffer(t)})
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "Ruling 6: fail open without keys")
	assert.Equal(t, 1.0, testutil.ToFloat64(f.bot.Metrics.VerifyUnavailable))

	// An asleep server's join still needs the wake path's Verify, which refuses
	// it: it was not let through, so it is not counted (review M1).
	f.asleep()
	resp, _ = sigDo(t, addr, sigReq{body: f.validOffer(t)})
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Equal(t, 1.0, testutil.ToFloat64(f.bot.Metrics.VerifyUnavailable))
}

// Readiness review m12: a join let through unverified is counted only once
// it is really answered, not when BDS then refuses it.
func TestBotJoinBedrockNoKeysCountedOnlyWhenAnswered(t *testing.T) {
	f := newBotFixture(t, true)
	f.ident.jwks.down.Store(true)
	f.bot.Guard.ForceAttackForTest(sigServer)
	f.backend.setAnswer(func(int32) string { return "" }) // the status applies only with an answer set
	f.backend.setStatus(func(int32) int { return http.StatusInternalServerError })
	addr := f.serve(t, 19132)
	resp, _ := sigDo(t, addr, sigReq{body: f.validOffer(t)})
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusInternalServerError, resp.StatusCode, "BDS refused the offer")
	assert.Equal(t, 0.0, testutil.ToFloat64(f.bot.Metrics.VerifyUnavailable))
}

func TestBotJoinBedrockMitigationOffNoVerify(t *testing.T) {
	f := newBotFixture(t, false)
	f.bot.Guard.ForceAttackForTest(sigServer)
	addr := f.serve(t, 19132)
	resp, _ := sigDo(t, addr, sigReq{body: f.junkOffer(t)})
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "with the setting off an attack refuses nobody")
	assert.Equal(t, 1.0, f.attempts("unknown", "host"), "the attempt is still counted")
}

func TestBotJoinBedrockStoreDownLetsThrough(t *testing.T) {
	f := newBotFixture(t, true)
	f.bot.Guard.ForceAttackForTest(sigServer)
	f.mr.Close()
	addr := f.serve(t, 19132, frozen)
	offer := f.offerFor(t, "2535400000000042")
	for i := range 4 {
		resp, _ := sigDo(t, addr, sigReq{body: offer})
		require.NotNil(t, resp)
		assert.Equal(t, http.StatusOK, resp.StatusCode, "join %d: a store error never refuses", i+1)
	}
	resp, _ := sigDo(t, addr, sigReq{body: f.junkOffer(t)})
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "the identity check needs no store")
}

// Ruling 5: legacy joins all arrive from the relay's address, so they are
// counted but never reach the detector.
func TestBotJoinLegacyEntranceNotFedToDetector(t *testing.T) {
	f := newBotFixture(t, false)
	addr := f.serve(t, sigLegacy)
	for range 100 {
		resp, _ := sigDo(t, addr, sigReq{host: "82.26.104.95:30042", body: f.validOffer(t)})
		require.NotNil(t, resp)
		require.Equal(t, http.StatusOK, resp.StatusCode)
	}
	assert.Equal(t, 100.0, f.attempts("unknown", "legacy"))
	assert.False(t, f.bot.Guard.UnderAttack(sigServer))
	families, err := f.reg.Gather()
	require.NoError(t, err)
	for _, fam := range families {
		assert.NotEqual(t, "nethernet_bot_attack_seconds_total", fam.GetName(), "the detector never saw the server")
		if fam.GetName() == "nethernet_join_attempts_total" {
			for _, m := range fam.GetMetric() {
				for _, l := range m.GetLabel() {
					if l.GetName() == "entrance" {
						assert.Equal(t, "legacy", l.GetValue())
					}
				}
			}
		}
	}
}

func TestBotJoinPrivateSourceNeverKnownGood(t *testing.T) {
	f := newBotFixture(t, false)
	f.mr.Set("kg:127.0.0.1", "x")
	f.mr.Set("kg:10.1.2.3", "x")
	f.mint(true)
	f.backend.uniqueAnswers(t) // one session per join
	addr := f.serve(t, 19132)
	resp, _ := sigDo(t, addr, sigReq{body: f.validOffer(t)}) // a direct loopback client
	require.NotNil(t, resp)

	f.opts.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	addr = f.serve(t, 19132)
	resp, _ = sigDo(t, addr, sigReq{body: f.validOffer(t), proxySrc: "10.1.2.3"})
	require.NotNil(t, resp)
	assert.Equal(t, 2.0, f.attempts("unknown", "host"))
	assert.Equal(t, 0.0, f.attempts("known", "host"))

	// Nor does a private source's long session ever mint.
	f.relay.mu.Lock()
	require.Len(t, f.relay.byPair, 2)
	for _, rs := range f.relay.byPair {
		assert.True(t, rs.s.SignalIP.IsLoopback() || rs.s.SignalIP.IsPrivate(), rs.s.SignalIP)
		rs.created = rs.created.Add(-11 * time.Minute)
		up, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(sigTarget)))
		require.NoError(t, err)
		rs.upstream = up // as if bound
	}
	f.relay.mu.Unlock()
	f.relay.closeAll()
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, []string{"kg:10.1.2.3", "kg:127.0.0.1"}, f.mr.Keys(), "nothing was added")
}

func TestBotJoinOffLeavesAwakeJoinsUnchecked(t *testing.T) {
	f := newSigFixture(t) // no Bot: the store address is empty
	addr := f.serve(t, 19132)
	resp, _ := sigDo(t, addr, sigReq{body: identLineRE.ReplaceAllString(f.validOffer(t), "a=identity:bm90LWEtdG9rZW4=\r")})
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestShadowResultCountedOnceAtDrop(t *testing.T) {
	f := newBotFixture(t, false)
	f.run(t)
	addr := f.serve(t, 19132)
	resp, _ := sigDo(t, addr, sigReq{body: f.junkOffer(t)})
	require.NotNil(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "stage 1: the shadow check never refuses")
	require.Eventually(t, func() bool {
		f.relay.mu.Lock()
		defer f.relay.mu.Unlock()
		rs := f.relay.byPair["2c69:QXyz"]
		return rs != nil && rs.shadow != ""
	}, 3*time.Second, 10*time.Millisecond, "the shadow result lands on the session")

	f.relay.reap(time.Now().Add(2 * time.Minute)) // unbound past UnboundTTL
	f.relay.closeAll()
	shadow := f.metrics.VerifyShadow
	assert.Equal(t, 1.0, testutil.ToFloat64(shadow.WithLabelValues("refused", "false")))
	assert.Equal(t, 1, testutil.CollectAndCount(shadow), "counted once, at the drop")
	assert.Equal(t, 0, testutil.CollectAndCount(f.metrics.IdentityRefusals), "a shadow check refuses no one")
}

func TestShadowSkipsTheWakePath(t *testing.T) {
	f := newBotFixture(t, false)
	f.run(t)
	f.asleep()
	f.waker.result = func(int) (WakeResult, error) { f.awake(); return WakeResult{Woken: true}, nil }
	addr := f.serve(t, 19132)
	resp, _ := sigDo(t, addr, sigReq{body: f.validOffer(t)})
	require.NotNil(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	time.Sleep(100 * time.Millisecond)
	f.relay.mu.Lock()
	rs := f.relay.byPair["2c69:QXyz"]
	f.relay.mu.Unlock()
	require.NotNil(t, rs)
	assert.Empty(t, rs.shadow, "a woken join was verified on its way in")
}

// Review I1(a): legacy joins are never shadowed; host joins are.
func TestShadowSkipsLegacyJoins(t *testing.T) {
	f := newBotFixture(t, false) // not run: submitted jobs stay queued
	legacy := f.serve(t, sigLegacy)
	resp, _ := sigDo(t, legacy, sigReq{host: "82.26.104.95:30042", body: f.validOffer(t)})
	require.NotNil(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Empty(t, f.bot.shadow, "a legacy join submits nothing to the pool")

	resp, _ = sigDo(t, f.serve(t, 19132), sigReq{body: f.validOffer(t)})
	require.NotNil(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Len(t, f.bot.shadow, 1, "a host join is shadowed")
}

// Review M5: an IPv6 player is looked up and minted under its /64.
func TestBotJoinIPv6SourceUsesItsSlash64(t *testing.T) {
	f := newBotFixture(t, false)
	f.opts.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	f.mint(true)
	addr := f.serve(t, 19132)
	resp, _ := sigDo(t, addr, sigReq{body: f.validOffer(t), proxySrc: "2001:db8:1:2::7"})
	require.NotNil(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, 1.0, f.attempts("unknown", "host"))

	f.relay.mu.Lock()
	rs := f.relay.byPair["2c69:QXyz"]
	require.NotNil(t, rs)
	rs.created = rs.created.Add(-11 * time.Minute)
	up, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(sigTarget)))
	require.NoError(t, err)
	rs.upstream = up // as if bound
	f.relay.mu.Unlock()
	f.relay.closeAll()
	require.Eventually(t, func() bool { return f.mr.Exists("kg:2001:db8:1:2::/64") }, 2*time.Second, 10*time.Millisecond,
		"minted under the /64 key")

	resp, _ = sigDo(t, addr, sigReq{body: f.validOffer(t), proxySrc: "2001:db8:1:2::99"})
	require.NotNil(t, resp)
	assert.Equal(t, 1.0, f.attempts("known", "host"), "another address in the /64 is known")
}

// Review M6: a server whose last route went and came back is counted again.
func TestBotJoinCountsAgainAfterRouteReturns(t *testing.T) {
	f := newBotFixture(t, false)
	f.routes.Remove(sigSvc) // the server stops: its last route goes
	f.bot.Guard.Attempt(sigServer, "203.0.113.9", false)
	assert.Equal(t, 0.0, f.attempts("unknown", "host"), "a forgotten server is ignored")

	f.awake() // it starts again
	addr := f.serve(t, 19132)
	resp, _ := sigDo(t, addr, sigReq{body: f.validOffer(t)})
	require.NotNil(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, 1.0, f.attempts("unknown", "host"))
}

// Shared attack state: a legacy join landing on a pod that has seen no join for
// the server must pass the Xbox check when another replica's attack key is live.
func TestBotJoinLegacySharedAttackNeedsXboxCheck(t *testing.T) {
	f := newBotFixture(t, true)
	f.awake() // the route reaches the tracker: this pod routes the server but saw no join
	f.mr.Set("attack:nethernet:"+sigServer, strconv.FormatInt(time.Now().UnixMilli(), 10)+":node-c")
	f.bot.Guard.SaveForTest(t.Context())
	addr := f.serve(t, sigLegacy)

	resp, _ := sigDo(t, addr, sigReq{host: "82.26.104.95:30042", body: f.junkOffer(t)})
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Equal(t, int32(0), f.backend.posts.Load())
}
