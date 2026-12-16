package botguard

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	mrserver "github.com/alicebob/miniredis/v2/server"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const gid = "srv-1"

var stage1 = LegacySettings(false, false, defaultK, defaultFloor, 0, 0)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type guardFixture struct {
	g   *Guard
	clk *testClock
	m   *Metrics
	reg *prometheus.Registry
}

func newGuardOn(t *testing.T, mr *miniredis.Miniredis, node string, at time.Time, nethernet bool) *guardFixture {
	t.Helper()
	st, err := newLogicStore(t, mr.Addr())
	require.NoError(t, err)
	reg := prometheus.NewRegistry()
	prefix, router := "mc_router", "mc-router"
	if nethernet {
		prefix, router = "nethernet", "nethernet"
	}
	m := NewMetrics(reg, prefix, nethernet)
	clk := &testClock{t: at}
	g := New(Config{Router: router, Node: node, Defaults: stage1, Now: clk.now}, st, m)
	return &guardFixture{g: g, clk: clk, m: m, reg: reg}
}

func newGuard(t *testing.T) (*guardFixture, *miniredis.Miniredis) {
	mr := miniredis.RunT(t)
	return newGuardOn(t, mr, "node-a", t0, false), mr
}

// second ends one second: the clock moves on and the guard ticks.
func (f *guardFixture) second(t *testing.T) {
	f.clk.advance(time.Second)
	f.g.tick(t.Context())
}

func (f *guardFixture) flood(id string, x int) {
	for i := range x {
		f.g.Attempt(id, fmt.Sprintf("198.51.100.%d", i), false)
	}
}

// warm registers id and runs it through warm-up at x=0.
func (f *guardFixture) warm(t *testing.T, id string) {
	f.g.Attempt(id, "203.0.113.1", true)
	for range warmupSeconds {
		f.second(t)
	}
	require.Equal(t, 0, f.g.servers[id].det.warm)
}

func (f *guardFixture) lastX(id string) float64 {
	d := f.g.servers[id].det
	return d.ring[(d.ringAt+clearWindowSeconds-1)%clearWindowSeconds]
}

func TestDetectorOneSourceCannotStartAnAttack(t *testing.T) {
	f, _ := newGuard(t)
	f.warm(t, gid)
	for range 120 {
		for range 1000 {
			f.g.Attempt(gid, "198.51.100.7", false)
		}
		f.second(t)
		require.Equal(t, 1.0, f.lastX(gid))
		require.False(t, f.g.UnderAttack(gid))
	}
}

func TestDetectorKnownSourcesAreNotCounted(t *testing.T) {
	f, _ := newGuard(t)
	f.warm(t, gid)
	for i := range 100 {
		f.g.Attempt(gid, fmt.Sprintf("198.51.100.%d", i), true)
	}
	f.second(t)
	assert.Equal(t, 0.0, f.lastX(gid))
	assert.False(t, f.g.UnderAttack(gid))
	assert.Equal(t, 101.0, testutil.ToFloat64(f.m.JoinAttempts.WithLabelValues(gid, "known")))
	assert.Equal(t, 0.0, testutil.ToFloat64(f.m.JoinAttempts.WithLabelValues(gid, "unknown")))
}

func TestGuardFloodStartsAttack(t *testing.T) {
	f, _ := newGuard(t)
	f.warm(t, gid)
	f.flood(gid, 6)
	f.second(t)
	assert.True(t, f.g.UnderAttack(gid))
	assert.False(t, f.g.UnderAttack("srv-unknown"))
	assert.Equal(t, 1.0, testutil.ToFloat64(f.m.flaggedSeconds.WithLabelValues(gid)))
	assert.Equal(t, 1.0, testutil.ToFloat64(f.m.attackSeconds.WithLabelValues(gid)))
}

func TestGuardSavesAndRestoresAttackOnlyWhenFresh(t *testing.T) {
	a, mr := newGuard(t)
	a.warm(t, gid)
	a.flood(gid, 20)
	a.second(t)
	require.True(t, a.g.UnderAttack(gid))
	a.g.save(t.Context())
	saved := a.clk.now()
	key := "state:mc-router:node-a:" + gid
	require.True(t, mr.Exists(key))
	assert.Equal(t, 24*time.Hour, mr.TTL(key))

	b := newGuardOn(t, mr, "node-a", saved.Add(30*time.Second), false)
	b.g.Attempt(gid, "203.0.113.1", true)
	b.second(t)
	assert.True(t, b.g.UnderAttack(gid), "restored from a save 30 s old")
	assert.Equal(t, 0, b.g.servers[gid].det.warm)

	c := newGuardOn(t, mr, "node-a", saved.Add(90*time.Second), false)
	c.g.Attempt(gid, "203.0.113.1", true)
	c.second(t)
	assert.False(t, c.g.UnderAttack(gid), "a save 90 s old restores no attack")
	assert.Equal(t, 0, c.g.servers[gid].det.warm, "but restores the baselines")

	d := newGuardOn(t, mr, "node-b", saved.Add(30*time.Second), false)
	d.g.Attempt(gid, "203.0.113.1", true)
	d.second(t)
	assert.False(t, d.g.UnderAttack(gid), "another node's save is not ours")
	assert.Equal(t, warmupSeconds-1, d.g.servers[gid].det.warm)
}

func TestGuardDoesNotSaveDuringWarmup(t *testing.T) {
	f, mr := newGuard(t)
	f.g.Attempt(gid, "203.0.113.1", true)
	f.second(t)
	f.g.save(t.Context())
	assert.False(t, mr.Exists("state:mc-router:node-a:"+gid))
}

func setClear(t *testing.T, mr *miniredis.Miniredis, id string, at time.Time) {
	require.NoError(t, mr.Set("clear:"+id, strconv.FormatInt(at.UnixMilli(), 10)))
}

func TestGuardClearResetsBaselinesFromLast10Minutes(t *testing.T) {
	f, mr := newGuard(t)
	f.warm(t, gid)
	for i := range clearWindowSeconds {
		f.flood(gid, 1+2*(i%2)) // 1, 3, 1, 3, ...: mean 2, population variance 1
		f.second(t)
	}
	f.g.ForceAttackForTest(gid)
	setClear(t, mr, gid, f.clk.now())
	f.g.poll(t.Context())
	d := f.g.servers[gid].det
	assert.False(t, f.g.UnderAttack(gid))
	assert.Equal(t, 0, d.warm)
	assert.InDelta(t, 2, d.fast.mean, 1e-9)
	assert.InDelta(t, 2, d.slow.mean, 1e-9)
	assert.InDelta(t, 1, d.fast.v, 1e-9)
	assert.InDelta(t, 1, d.slow.v, 1e-9)
}

func TestGuardClearWithoutWindowStartsWarmup(t *testing.T) {
	f, mr := newGuard(t)
	f.warm(t, gid) // 300 s seen, under the 600 s window
	f.g.ForceAttackForTest(gid)
	setClear(t, mr, gid, f.clk.now())
	f.g.poll(t.Context())
	assert.False(t, f.g.UnderAttack(gid))
	assert.Equal(t, warmupSeconds, f.g.servers[gid].det.warm)
}

func TestGuardClearStampAppliedOnce(t *testing.T) {
	f, mr := newGuard(t)
	f.warm(t, gid)
	f.g.ForceAttackForTest(gid)
	setClear(t, mr, gid, f.clk.now())
	f.g.poll(t.Context())
	require.False(t, f.g.UnderAttack(gid))

	f.g.ForceAttackForTest(gid)
	f.g.poll(t.Context())
	assert.True(t, f.g.UnderAttack(gid), "the same stamp is not applied again")

	setClear(t, mr, gid, f.clk.now().Add(time.Second))
	f.g.poll(t.Context())
	assert.False(t, f.g.UnderAttack(gid), "a newer stamp is")
}

func TestGuardRestartAfterClearDoesNotRevive(t *testing.T) {
	a, mr := newGuard(t)
	a.warm(t, gid)
	a.g.ForceAttackForTest(gid)
	a.g.save(t.Context())
	saved := a.clk.now()
	setClear(t, mr, gid, saved.Add(5*time.Second))

	b := newGuardOn(t, mr, "node-a", saved.Add(10*time.Second), false)
	b.g.Attempt(gid, "203.0.113.1", true)
	b.second(t)
	assert.False(t, b.g.UnderAttack(gid), "an attack saved before the clear stays cleared")
	assert.Equal(t, warmupSeconds-1, b.g.servers[gid].det.warm, "no 10-minute window: warm-up")
	b.g.poll(t.Context())
	assert.Equal(t, warmupSeconds-1, b.g.servers[gid].det.warm, "and the stamp is not applied twice")
}

func TestGuardSettingsDriveDetection(t *testing.T) {
	f, mr := newGuard(t)
	require.NoError(t, mr.Set("settings", `{"javaMitigation":false,"bedrockMitigation":false,"k":6,"floor":7}`))
	f.g.poll(t.Context())
	f.warm(t, gid)
	f.flood(gid, 7)
	f.second(t)
	assert.False(t, f.g.UnderAttack(gid), "7 is at the floor")
	f.flood(gid, 8)
	f.second(t)
	assert.True(t, f.g.UnderAttack(gid))
}

func TestGuardMitigationGaugeFollowsRouter(t *testing.T) {
	mr := miniredis.RunT(t)
	require.NoError(t, mr.Set("settings", `{"javaMitigation":false,"bedrockMitigation":true,"k":6,"floor":5}`))
	j := newGuardOn(t, mr, "node-a", t0, false)
	n := newGuardOn(t, mr, "node-a", t0, true)
	j.g.poll(t.Context())
	n.g.poll(t.Context())
	assert.Equal(t, 0.0, testutil.ToFloat64(j.m.mitigationEnabled))
	assert.Equal(t, 1.0, testutil.ToFloat64(n.m.mitigationEnabled))
}

func TestGuardRunPollsAtStartAndStops(t *testing.T) {
	f, mr := newGuard(t)
	require.NoError(t, mr.Set("settings", `{"javaMitigation":true,"bedrockMitigation":false,"k":6,"floor":5}`))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { f.g.Run(ctx); close(done) }()
	assert.Eventually(t, func() bool { return f.g.Settings().JavaOffline.Mitigation }, time.Second, 5*time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func TestGuardRestoresStartedStoreDown(t *testing.T) {
	a, mr := newGuard(t)
	a.warm(t, gid)
	mr.SetError("LOADING")
	a.g.save(t.Context()) // a second with only failed calls: the store is down
	a.flood(gid, 20)
	a.second(t)
	require.True(t, a.g.UnderAttack(gid))
	assertGauge(t, 1, a.m.attackStartedStoreDown.WithLabelValues(gid))
	mr.SetError("")
	a.g.save(t.Context())
	saved := a.clk.now()

	b := newGuardOn(t, mr, "node-a", saved.Add(10*time.Second), false)
	b.g.Attempt(gid, "203.0.113.1", true)
	b.second(t)
	require.True(t, b.g.UnderAttack(gid))
	assertGauge(t, 1, b.m.attackStartedStoreDown.WithLabelValues(gid), "the episode keeps its flag across a restart")
}

func TestGuardStoreDownNeedsAWholeSecondOfFailures(t *testing.T) {
	f, mr := newGuard(t)
	f.warm(t, gid)
	f.g.ForceAttackForTest(gid)
	label := func() string { return series(t, f.reg, "mc_router_bot_attack_active")[0]["store_down"] }

	for _, failLast := range []bool{false, true} {
		calls := []string{"LOADING", ""}
		if failLast {
			calls = []string{"", "LOADING"}
		}
		for _, e := range calls {
			mr.SetError(e)
			_, _ = f.g.st.KnownGood(t.Context(), "1.2.3.4")
		}
		f.second(t)
		assert.Equal(t, "false", label(), "one failure among answers is not down (failure last: %v)", failLast)
	}

	mr.SetError("LOADING")
	_, _ = f.g.st.KnownGood(t.Context(), "1.2.3.4")
	f.second(t)
	assert.Equal(t, "true", label(), "a second of failures only is down")
	f.second(t)
	assert.Equal(t, "true", label(), "a second with no call keeps the last value")

	for range storeUpAfter {
		mr.SetError("")
		_, _ = f.g.st.KnownGood(t.Context(), "1.2.3.4")
		f.second(t)
	}
	assert.Equal(t, "false", label(), "up again after %d answered seconds in a row", storeUpAfter)
}

// Readiness review m7: in a partial outage the label must not flip every
// second. It goes down on a second of failures only, and comes back up only
// after storeUpAfter answered seconds in a row.
func TestGuardStoreDownLabelDoesNotFlap(t *testing.T) {
	f, mr := newGuard(t)
	f.warm(t, gid)
	f.g.ForceAttackForTest(gid)
	label := func() string { return series(t, f.reg, "mc_router_bot_attack_active")[0]["store_down"] }
	call := func(e string) {
		mr.SetError(e)
		_, _ = f.g.st.KnownGood(t.Context(), "1.2.3.4")
	}

	for i := range 5 { // fail, answer, fail, answer, fail
		if i%2 == 0 {
			call("LOADING")
		} else {
			call("")
		}
		f.second(t)
		assert.Equal(t, "true", label(), "second %d of an alternating outage", i)
	}
	for i := range storeUpAfter - 1 {
		call("")
		f.second(t)
		assert.Equal(t, "true", label(), "answered second %d", i+1)
	}
	f.second(t) // a second with no call neither counts nor resets the run
	assert.Equal(t, "true", label())
	call("")
	f.second(t)
	assert.Equal(t, "false", label())
}

// Readiness review m8: a forgotten server's tombstone is pruned after a day.
func TestGuardPrunesTombstonesAfterADay(t *testing.T) {
	f, _ := newGuard(t)
	f.g.Forget(gid)
	f.clk.advance(goneTTL - time.Second)
	f.second(t)
	assert.Contains(t, f.g.gone, gid, "kept for a day")
	f.second(t)
	assert.NotContains(t, f.g.gone, gid, "pruned after a day")
}

func TestGuardRetriesAFailedRestore(t *testing.T) {
	a, mr := newGuard(t)
	a.warm(t, gid)
	a.g.ForceAttackForTest(gid)
	a.g.save(t.Context())
	saved := a.clk.now()

	b := newGuardOn(t, mr, "node-a", saved.Add(5*time.Second), false)
	b.g.Attempt(gid, "203.0.113.1", true)
	mr.SetError("LOADING")
	b.second(t)
	require.False(t, b.g.UnderAttack(gid), "the first read failed: warm-up")
	mr.SetError("")
	b.second(t)
	assert.True(t, b.g.UnderAttack(gid), "the next tick retries and restores the fresh attack")
	assert.Equal(t, 0, b.g.servers[gid].det.warm)
}

func TestGuardStopsRetryingRestoreAfterWarmup(t *testing.T) {
	f, mr := newGuard(t)
	f.g.Attempt(gid, "203.0.113.1", true)
	mr.SetError("LOADING")
	for range warmupSeconds {
		f.second(t)
	}
	mr.SetError("")
	require.Equal(t, 0, f.g.servers[gid].det.warm)
	assert.False(t, f.g.servers[gid].retry, "warm-up ended: no more restore reads")
}

func TestGuardAttemptAfterForgetIsIgnoredUntilTrack(t *testing.T) {
	f, _ := newGuard(t)
	f.g.Attempt(gid, "198.51.100.1", false)
	f.g.Forget(gid)
	f.g.Attempt(gid, "198.51.100.1", false)
	_, back := f.g.servers[gid]
	assert.False(t, back, "a late attempt does not bring a forgotten server back")
	assert.Zero(t, serverIDs(t, f.reg)[gid])

	f.g.Track(gid)
	f.g.Attempt(gid, "198.51.100.1", false)
	_, back = f.g.servers[gid]
	assert.True(t, back, "a route appeared again")
}

func TestGuardNewRefusesEmptyNode(t *testing.T) {
	mr := miniredis.RunT(t)
	st, err := newLogicStore(t, mr.Addr())
	require.NoError(t, err)
	assert.Panics(t, func() {
		New(Config{Router: "mc-router", Defaults: stage1}, st, NewMetrics(prometheus.NewRegistry(), "mc_router", false))
	})
}

const sharedKey = "attack:mc-router:" + gid

// sharedValue is an attack:<router>:<id> value: the start in unix ms, then
// the writer's node.
func sharedValue(start time.Time, node string) string {
	return strconv.FormatInt(start.UnixMilli(), 10) + ":" + node
}

// sharedReplica is replica B: it routes gid, is past the restore read and has
// no attack of its own.
func sharedReplica(t *testing.T, mr *miniredis.Miniredis, at time.Time) *guardFixture {
	b := newGuardOn(t, mr, "node-b", at, false)
	b.g.Attempt(gid, "203.0.113.1", true)
	b.second(t)
	return b
}

func TestGuardSharedAttackFollowsAnotherReplica(t *testing.T) {
	a, mr := newGuard(t)
	a.warm(t, gid)
	a.flood(gid, 20)
	a.second(t)
	require.True(t, a.g.UnderAttack(gid))
	a.g.save(t.Context())
	require.True(t, mr.Exists(sharedKey))
	assert.Equal(t, 30*time.Second, mr.TTL(sharedKey))
	v, _ := mr.Get(sharedKey)
	assert.Equal(t, sharedValue(a.g.servers[gid].det.since, "node-a"), v, "the attack's start, unix ms, and the writer's node")

	b := sharedReplica(t, mr, a.clk.now())
	require.False(t, b.g.UnderAttack(gid))
	b.g.save(t.Context())
	assert.True(t, b.g.UnderAttack(gid), "B follows A on its next save cycle")
	b.second(t)
	assert.True(t, b.g.UnderAttack(gid))
	assert.Equal(t, 0.0, testutil.ToFloat64(b.m.attackSeconds.WithLabelValues(gid)), "B reports no attack of its own")
	assertGauge(t, 0, b.m.attackActive.WithLabelValues(gid, "false"))
	assertGauge(t, 0, b.m.attackStartedStoreDown.WithLabelValues(gid))
	assert.False(t, mr.Exists("attack:mc-router:other"))
}

func TestGuardSharedAttackNotNewerThanClearIsIgnored(t *testing.T) {
	mr := miniredis.RunT(t)
	b := sharedReplica(t, mr, t0)
	setClear(t, mr, gid, t0)
	b.g.poll(t.Context())
	for _, start := range []time.Time{t0, t0.Add(-time.Second)} {
		require.NoError(t, mr.Set(sharedKey, sharedValue(start, "node-c")))
		b.g.save(t.Context())
		assert.False(t, b.g.UnderAttack(gid), "an attack started at %v, cleared at %v", start, t0)
	}
	require.NoError(t, mr.Set(sharedKey, sharedValue(t0.Add(time.Millisecond), "node-c")))
	b.g.save(t.Context())
	assert.True(t, b.g.UnderAttack(gid), "an attack started after the clear")
}

func TestGuardSharedAttackStoreErrorFailsOpen(t *testing.T) {
	mr := miniredis.RunT(t)
	b := sharedReplica(t, mr, t0)
	require.NoError(t, mr.Set(sharedKey, sharedValue(t0, "node-c")))
	b.g.save(t.Context())
	require.True(t, b.g.UnderAttack(gid))
	mr.SetError("LOADING")
	b.g.save(t.Context())
	assert.False(t, b.g.UnderAttack(gid), "an unreadable key counts as not under attack")
}

func TestGuardSharedAttackLapsesAfterLocalAttackEnds(t *testing.T) {
	a, mr := newGuard(t)
	a.warm(t, gid)
	a.g.ForceAttackForTest(gid)
	a.g.save(t.Context())
	b := sharedReplica(t, mr, a.clk.now())
	b.g.save(t.Context())
	require.True(t, b.g.UnderAttack(gid))

	for range attackEndQuietSeconds {
		a.second(t)
	}
	require.False(t, a.g.UnderAttack(gid))
	mr.FastForward(20 * time.Second)
	a.g.save(t.Context())
	assert.False(t, a.g.UnderAttack(gid), "A's own key does not keep A under attack")
	mr.FastForward(10 * time.Second)
	assert.False(t, mr.Exists(sharedKey), "A stopped writing, so the key lapsed 30 s after its last write")
	b.g.save(t.Context())
	assert.False(t, b.g.UnderAttack(gid))
}

func TestGuardClearResetsSharedAttackAtOnce(t *testing.T) {
	mr := miniredis.RunT(t)
	b := sharedReplica(t, mr, t0)
	require.NoError(t, mr.Set(sharedKey, sharedValue(t0, "node-c")))
	b.g.save(t.Context())
	require.True(t, b.g.UnderAttack(gid))
	setClear(t, mr, gid, t0.Add(time.Second))
	b.g.poll(t.Context())
	assert.False(t, b.g.UnderAttack(gid), "the clear applies before the next save cycle")
}

// attackingReplica is replica A with gid under a local attack, saved once.
func attackingReplica(t *testing.T) (*guardFixture, *miniredis.Miniredis) {
	a, mr := newGuard(t)
	a.warm(t, gid)
	a.g.ForceAttackForTest(gid)
	a.g.save(t.Context())
	require.True(t, mr.Exists(sharedKey))
	return a, mr
}

func TestGuardSharedAttackReachesARoutedServerWithNoJoin(t *testing.T) {
	a, mr := attackingReplica(t)
	b := newGuardOn(t, mr, "node-b", a.clk.now(), false)
	b.g.Track(gid)
	b.g.SaveForTest(t.Context())
	assert.True(t, b.g.UnderAttack(gid), "a routed server with no join on B follows A")
	_, detected := b.g.servers[gid]
	assert.False(t, detected, "reading the shared key starts no detector")
	assert.Zero(t, serverIDs(t, b.reg)[gid], "and no series")
}

func TestGuardSharedAttackOnARoutedServerHonoursTheClear(t *testing.T) {
	a, mr := attackingReplica(t)
	setClear(t, mr, gid, a.clk.now().Add(time.Second))
	b := newGuardOn(t, mr, "node-b", a.clk.now(), false)
	b.g.Track(gid)
	b.g.SaveForTest(t.Context())
	assert.False(t, b.g.UnderAttack(gid), "an attack started before the clear")
}

func TestGuardForgetStopsTheSharedRead(t *testing.T) {
	a, mr := attackingReplica(t)
	b := newGuardOn(t, mr, "node-b", a.clk.now(), false)
	b.g.Track(gid)
	b.g.SaveForTest(t.Context())
	require.True(t, b.g.UnderAttack(gid))
	b.g.Forget(gid)
	assert.False(t, b.g.UnderAttack(gid))
	n := mr.CommandCount()
	b.g.SaveForTest(t.Context())
	assert.Equal(t, n, mr.CommandCount(), "nothing is left to read")
}

// Review I-1: the first join on a quiet replica makes the server's entry ready
// on the next tick; it must keep following the shared attack until its own
// save cycle reads the key again.
func TestGuardSharedAttackSurvivesTheFirstJoin(t *testing.T) {
	a, mr := attackingReplica(t)
	b := newGuardOn(t, mr, "node-b", a.clk.now(), false)
	b.g.Track(gid)
	b.g.SaveForTest(t.Context())
	require.True(t, b.g.UnderAttack(gid))
	b.g.Attempt(gid, "198.51.100.1", false) // the first join
	assert.True(t, b.g.UnderAttack(gid), "challenged while its entry is pending")
	for i := range 10 {
		b.second(t)
		assert.True(t, b.g.UnderAttack(gid), "a later join %d s on is still challenged", i+1)
	}
}

// Review M-4: a clear already read for a routed server still holds when the
// first join's restore read fails.
func TestGuardSharedAttackKeepsTheClearWhenTheRestoreFails(t *testing.T) {
	a, mr := attackingReplica(t)
	setClear(t, mr, gid, a.clk.now().Add(time.Second))
	b := newGuardOn(t, mr, "node-b", a.clk.now(), false)
	b.g.Track(gid)
	b.g.SaveForTest(t.Context())
	require.False(t, b.g.UnderAttack(gid))
	b.g.Attempt(gid, "198.51.100.1", false)
	mr.SetError("LOADING")
	b.second(t)
	mr.SetError("")
	b.g.save(t.Context())
	assert.False(t, b.g.UnderAttack(gid), "an attack older than the clear stays cleared")
}

// Review M-1: a replica restarted while the key from its own attack is still
// live ignores it, before and after the first join.
func TestGuardRestartIgnoresItsOwnSharedKey(t *testing.T) {
	a, mr := attackingReplica(t)
	for range attackEndQuietSeconds {
		a.second(t)
	}
	require.False(t, a.g.UnderAttack(gid))
	a.g.save(t.Context())
	require.True(t, mr.Exists(sharedKey), "the key from A's last attack save is still live")

	r := newGuardOn(t, mr, "node-a", a.clk.now().Add(5*time.Second), false)
	r.g.Track(gid)
	r.g.SaveForTest(t.Context())
	assert.False(t, r.g.UnderAttack(gid), "routed only: its own node's key")
	r.g.Attempt(gid, "198.51.100.1", false)
	r.second(t)
	r.g.save(t.Context())
	assert.False(t, r.g.UnderAttack(gid), "after the restore: still its own key")
}

func TestGuardSharedValueWithoutNodeIsNotShared(t *testing.T) {
	mr := miniredis.RunT(t)
	b := sharedReplica(t, mr, t0)
	require.NoError(t, mr.Set(sharedKey, strconv.FormatInt(t0.UnixMilli(), 10)))
	b.g.save(t.Context())
	assert.False(t, b.g.UnderAttack(gid))
}

// firstJoinRestoreFails gives B a routed gid whose first join's restore read
// fails, so its entry is ready with the restore retried each tick.
func firstJoinRestoreFails(t *testing.T, b *guardFixture, mr *miniredis.Miniredis) {
	b.g.Attempt(gid, "198.51.100.1", false)
	mr.SetError("LOADING")
	b.second(t)
	mr.SetError("")
	require.True(t, b.g.servers[gid].retry)
}

// Re-review N-1 (probe R1): a retry tick must not overwrite the save's fresh
// read with the routed read from before the entry was ready.
func TestGuardRetryTickKeepsASharedAttackReadBySave(t *testing.T) {
	a, mr := newGuard(t)
	a.warm(t, gid)
	b := newGuardOn(t, mr, "node-b", a.clk.now(), false)
	b.g.Track(gid)
	b.g.SaveForTest(t.Context()) // no key yet
	firstJoinRestoreFails(t, b, mr)
	a.g.ForceAttackForTest(gid)
	a.g.save(t.Context())
	b.g.save(t.Context())
	require.True(t, b.g.UnderAttack(gid))
	b.second(t)
	assert.True(t, b.g.UnderAttack(gid), "still under attack after the retry tick")
}

// Re-review N-1 (probe R2): nor does it bring back an attack the save read as lapsed.
func TestGuardRetryTickKeepsALapsedAttackLapsed(t *testing.T) {
	_, mr := attackingReplica(t)
	b := newGuardOn(t, mr, "node-b", t0, false)
	b.g.Track(gid)
	b.g.SaveForTest(t.Context())
	require.True(t, b.g.UnderAttack(gid))
	firstJoinRestoreFails(t, b, mr)
	mr.Del(sharedKey)
	b.g.save(t.Context())
	require.False(t, b.g.UnderAttack(gid))
	b.second(t)
	assert.False(t, b.g.UnderAttack(gid), "a lapsed attack stays lapsed after the retry tick")
}

func TestGuardSaveNowWritesStateAndReportsAFailedWrite(t *testing.T) {
	f, mr := newGuard(t)
	f.warm(t, gid)
	require.NoError(t, f.g.SaveNow(t.Context()))
	assert.True(t, mr.Exists("state:mc-router:node-a:"+gid))

	mr.SetError("store down")
	assert.Error(t, f.g.SaveNow(t.Context()))
}

// F2 review M3: after SaveNow the old process stops its periodic saves, so its decaying
// detector does not overwrite what the next process restored; an abort turns them back on.
func TestGuardSaveNowStopsPeriodicSavesUntilResumed(t *testing.T) {
	f, mr := newGuard(t)
	f.warm(t, gid)
	key := "state:mc-router:node-a:" + gid
	require.NoError(t, f.g.SaveNow(t.Context()))
	mr.Del(key)
	f.g.periodicSave(t.Context())
	assert.False(t, mr.Exists(key), "a periodic save ran after SaveNow")

	f.g.ResumeSaves()
	f.g.periodicSave(t.Context())
	assert.True(t, mr.Exists(key), "periodic saves did not come back after ResumeSaves")
}

// A process taking over in a handover reloads before it accepts: the attack the old
// process saved holds before the first join, and the settings key is read again.
func TestGuardReloadRestoresSavedStateBeforeAnyJoin(t *testing.T) {
	a, mr := newGuard(t)
	a.warm(t, gid)
	a.flood(gid, 20)
	a.second(t)
	require.True(t, a.g.UnderAttack(gid))
	require.NoError(t, a.g.SaveNow(t.Context()))
	require.NoError(t, mr.Set("settings", `{"javaMitigation":true,"k":7,"floor":9}`))

	b := newGuardOn(t, mr, "node-a", a.clk.now().Add(time.Second), false)
	b.g.Track(gid)
	b.g.Track("srv-never-joined")
	require.False(t, b.g.UnderAttack(gid))
	require.NoError(t, b.g.Reload(t.Context()))
	assert.True(t, b.g.UnderAttack(gid), "the saved attack holds before the first join")
	assert.Equal(t, LegacySettings(true, false, 7, 9, 0, 0), b.g.Settings())
	assert.NotContains(t, b.g.servers, "srv-never-joined", "no detector for a server with nothing saved")

	mr.SetError("store down")
	assert.Error(t, b.g.Reload(t.Context()))
}

// A failed first poll counts as loaded: a store outage must not block a handover.
func TestGuardSettingsLoadedAfterTheFirstPoll(t *testing.T) {
	f, mr := newGuard(t)
	mr.SetError("store down")
	select {
	case <-f.g.SettingsLoaded():
		t.Fatal("loaded before Run polled")
	default:
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go f.g.Run(ctx)
	select {
	case <-f.g.SettingsLoaded():
	case <-time.After(5 * time.Second):
		t.Fatal("SettingsLoaded did not close after the first poll")
	}
}

// rateFlags are the connection rate limit flags of the rate settings tests.
var rateFlags = LegacySettings(false, false, defaultK, defaultFloor, 200, 5)

func newRateGuard(t *testing.T, mr *miniredis.Miniredis) *guardFixture {
	t.Helper()
	st, err := newLogicStore(t, mr.Addr())
	require.NoError(t, err)
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg, "mc_router", false)
	clk := &testClock{t: t0}
	g := New(Config{Router: "mc-router", Node: "node-a", Defaults: rateFlags, Now: clk.now}, st, m)
	return &guardFixture{g: g, clk: clk, m: m, reg: reg}
}

func TestDecodeRateFieldsInBounds(t *testing.T) {
	mr := miniredis.RunT(t)
	f := newRateGuard(t, mr)
	for _, c := range []struct {
		v             string
		global, perIP int
	}{
		{`{"connRateLimit":1000,"connRateLimitPerIp":20}`, 1000, 20},
		{`{"connRateLimit":50,"connRateLimitPerIp":2}`, 50, 2},
		{`{"connRateLimit":100000,"connRateLimitPerIp":1000}`, 100000, 1000},
	} {
		require.NoError(t, mr.Set("settings", c.v))
		f.g.poll(t.Context())
		s := f.g.Settings()
		assert.Equal(t, c.global, s.ConnRateLimit, c.v)
		assert.Equal(t, c.perIP, s.ConnRateLimitPerIP, c.v)
	}
	assert.Equal(t, 0.0, testutil.ToFloat64(f.m.settingsRejected.WithLabelValues("connRateLimit")))
	assert.Equal(t, 0.0, testutil.ToFloat64(f.m.settingsRejected.WithLabelValues("connRateLimitPerIp")))
}

// A value out of the owner's bounds (global 50-100000, per IP 2-1000) takes the
// flag value, not the last value read, and is counted.
func TestDecodeRateFieldsOutOfBounds(t *testing.T) {
	mr := miniredis.RunT(t)
	f := newRateGuard(t, mr)
	for i, v := range []string{`0`, `49`, `100001`} {
		require.NoError(t, mr.Set("settings", `{"connRateLimit":1000}`))
		f.g.poll(t.Context())
		require.Equal(t, 1000, f.g.Settings().ConnRateLimit)
		require.NoError(t, mr.Set("settings", `{"connRateLimit":`+v+`}`))
		f.g.poll(t.Context())
		assert.Equal(t, rateFlags.ConnRateLimit, f.g.Settings().ConnRateLimit, v)
		assert.Equal(t, float64(i+1), testutil.ToFloat64(f.m.settingsRejected.WithLabelValues("connRateLimit")), v)
	}
	for i, v := range []string{`0`, `1`, `1001`} {
		require.NoError(t, mr.Set("settings", `{"connRateLimitPerIp":20}`))
		f.g.poll(t.Context())
		require.Equal(t, 20, f.g.Settings().ConnRateLimitPerIP)
		require.NoError(t, mr.Set("settings", `{"connRateLimitPerIp":`+v+`}`))
		f.g.poll(t.Context())
		assert.Equal(t, rateFlags.ConnRateLimitPerIP, f.g.Settings().ConnRateLimitPerIP, v)
		assert.Equal(t, float64(i+1), testutil.ToFloat64(f.m.settingsRejected.WithLabelValues("connRateLimitPerIp")), v)
	}
}

// An older API writes only k and floor: the rate limits keep the flag values.
func TestDecodeRateFieldsAbsent(t *testing.T) {
	mr := miniredis.RunT(t)
	f := newRateGuard(t, mr)
	require.NoError(t, mr.Set("settings", `{"k":4,"floor":7}`))
	f.g.poll(t.Context())
	want := LegacySettings(false, false, 4, 7, rateFlags.ConnRateLimit, rateFlags.ConnRateLimitPerIP)
	assert.Equal(t, want, f.g.Settings())
	assert.Equal(t, 0.0, testutil.ToFloat64(f.m.settingsRejected.WithLabelValues("connRateLimit")))
}

func TestOnSettingsCalledAfterAPollThatChangedThem(t *testing.T) {
	mr := miniredis.RunT(t)
	f := newRateGuard(t, mr)
	var got []Settings
	f.g.OnSettings(func(s Settings) { got = append(got, s) })
	require.Equal(t, []Settings{rateFlags}, got, "registering replays the settings as they are")

	f.g.poll(t.Context()) // no key: nothing changed
	assert.Len(t, got, 1)

	require.NoError(t, mr.Set("settings", `{"connRateLimit":1000,"connRateLimitPerIp":20}`))
	f.g.poll(t.Context())
	f.g.poll(t.Context()) // the same key again: no call
	want := rateFlags
	want.ConnRateLimit, want.ConnRateLimitPerIP = 1000, 20
	assert.Equal(t, []Settings{rateFlags, want}, got)
}

// The process taking over in a handover starts from the flags and reads the same
// key in Reload: it ends with the old process's limits and tells OnSettings.
func TestReloadTakesTheStoredRates(t *testing.T) {
	mr := miniredis.RunT(t)
	old := newRateGuard(t, mr)
	require.NoError(t, mr.Set("settings", `{"connRateLimit":3000,"connRateLimitPerIp":30}`))
	old.g.poll(t.Context())

	next := newRateGuard(t, mr)
	var got []Settings
	next.g.OnSettings(func(s Settings) { got = append(got, s) })
	require.NoError(t, next.g.Reload(t.Context()))
	assert.Equal(t, old.g.Settings(), next.g.Settings())
	assert.Equal(t, []Settings{rateFlags, old.g.Settings()}, got)
}

// A rate field the key had and then lost (an API rolled back to one that writes only
// k and floor) takes the flag value, not the last value: every process agrees, the
// old one and one started after. k and floor keep their last value.
func TestDecodeRateFieldsAbsentAfterPresentTakeTheFlags(t *testing.T) {
	mr := miniredis.RunT(t)
	f := newRateGuard(t, mr)
	require.NoError(t, mr.Set("settings", `{"k":4,"floor":7,"connRateLimit":1000,"connRateLimitPerIp":20}`))
	f.g.poll(t.Context())
	require.Equal(t, 1000, f.g.Settings().ConnRateLimit)

	require.NoError(t, mr.Set("settings", `{"javaMitigation":true}`))
	f.g.poll(t.Context())
	want := LegacySettings(true, false, 4, 7, rateFlags.ConnRateLimit, rateFlags.ConnRateLimitPerIP)
	assert.Equal(t, want, f.g.Settings())
	assert.Equal(t, 0.0, testutil.ToFloat64(f.m.settingsRejected.WithLabelValues("connRateLimit")), "absent is not a reject")
}

// A missing settings key gives the rate limits the flag values, as a process started
// then would have (k, floor and the switches keep their last value). A store error is
// not a missing key: everything stays.
func TestMissingKeyRatesTakeTheFlagsStoreErrorKeepsThem(t *testing.T) {
	mr := miniredis.RunT(t)
	f := newRateGuard(t, mr)
	stored := `{"javaMitigation":true,"k":4,"floor":7,"connRateLimit":1000,"connRateLimitPerIp":20}`
	require.NoError(t, mr.Set("settings", stored))
	f.g.poll(t.Context())
	last := f.g.Settings()
	require.Equal(t, 1000, last.ConnRateLimit)

	mr.SetError("LOADING")
	f.g.poll(t.Context())
	assert.Equal(t, last, f.g.Settings(), "store unreachable: the last rates")
	mr.SetError("")

	mr.Del("settings")
	f.g.poll(t.Context())
	want := last
	want.ConnRateLimit, want.ConnRateLimitPerIP = rateFlags.ConnRateLimit, rateFlags.ConnRateLimitPerIP
	assert.Equal(t, want, f.g.Settings(), "key deleted: the flag rates, the rest kept")
	assert.Equal(t, 1.0, testutil.ToFloat64(f.m.settingsMissing))
}

// useSettings replaces the guard's settings, as a poll of that key would.
func (f *guardFixture) useSettings(s Settings) {
	f.g.mu.Lock()
	f.g.settings = s
	f.g.mu.Unlock()
}

// settle waits for the guard's asynchronous store writes.
func (f *guardFixture) settle() { f.g.st.writes.Wait() }

func setPause(t *testing.T, mr *miniredis.Miniredis, id string, until time.Time) {
	require.NoError(t, mr.Set("pause:"+id, fmt.Sprintf(`{"until":%d,"by":"user-1"}`, until.UnixMilli())))
}

func TestModeOfflineIsSticky(t *testing.T) {
	f, mr := newGuard(t)
	f.g.Track("s1")
	require.NoError(t, mr.Set("mode:s1", "offline"))
	mr.SetTTL("mode:s1", 72*time.Hour)
	f.g.ObserveMode("s1", ModeOnline)
	f.settle()
	v, _ := mr.Get("mode:s1")
	assert.Equal(t, "offline", v, "online never overwrites a live offline")
	assert.LessOrEqual(t, mr.TTL("mode:s1"), 72*time.Hour, "and does not refresh its TTL")
	assert.Equal(t, JavaOffline, f.g.ProfileOf("s1"))
}

func TestModeOfflineOverwritesOnline(t *testing.T) {
	f, mr := newGuard(t)
	f.g.Track("s1")
	require.NoError(t, mr.Set("mode:s1", "online"))
	f.g.ObserveMode("s1", ModeOffline)
	f.settle()
	v, _ := mr.Get("mode:s1")
	assert.Equal(t, "offline", v)
	assert.Equal(t, 7*24*time.Hour, mr.TTL("mode:s1"))
}

func TestModeWriteThrottledPerVerdict(t *testing.T) {
	f, mr := newGuard(t)
	f.g.Track("s1")
	f.g.ObserveMode("s1", ModeOffline)
	f.settle()
	require.True(t, mr.Exists("mode:s1"), "the first verdict writes")
	mr.Del("mode:s1")
	f.clk.advance(10 * time.Minute)
	f.g.ObserveMode("s1", ModeOffline)
	f.settle()
	assert.False(t, mr.Exists("mode:s1"), "a second verdict within the hour writes nothing")
	f.clk.advance(51 * time.Minute)
	f.g.ObserveMode("s1", ModeOffline)
	f.settle()
	assert.True(t, mr.Exists("mode:s1"), "61 minutes after the first it writes again")
}

func TestModeMissingMeansJavaOffline(t *testing.T) {
	f, mr := newGuard(t)
	f.g.Track("s1")
	f.g.poll(t.Context())
	assert.Equal(t, JavaOffline, f.g.ProfileOf("s1"))
	require.NoError(t, mr.Set("mode:s1", "online"))
	f.g.poll(t.Context())
	assert.Equal(t, JavaOnline, f.g.ProfileOf("s1"))
}

func TestOnlineVerdictWaitsForPoll(t *testing.T) {
	f, _ := newGuard(t)
	f.g.Track("s1")
	f.g.ObserveMode("s1", ModeOnline)
	assert.Equal(t, JavaOffline, f.g.ProfileOf("s1"), "a local online verdict does not reach memory")
	f.settle()
	f.g.poll(t.Context())
	assert.Equal(t, JavaOnline, f.g.ProfileOf("s1"), "the poll brings it")
	f.g.ObserveMode("s1", ModeOffline)
	assert.Equal(t, JavaOffline, f.g.ProfileOf("s1"), "an offline verdict applies at once")
}

func TestModeStoreDownKeepsMemory(t *testing.T) {
	f, mr := newGuard(t)
	f.g.Track("s1")
	require.NoError(t, mr.Set("mode:s1", "online"))
	f.g.poll(t.Context())
	require.Equal(t, JavaOnline, f.g.ProfileOf("s1"))
	mr.SetError("LOADING")
	f.g.poll(t.Context())
	assert.Equal(t, JavaOnline, f.g.ProfileOf("s1"))
	assert.Equal(t, 1.0, testutil.ToFloat64(f.m.storeErrors.WithLabelValues("profile_read")))
}

func TestNetherNetProfileIsAlwaysBedrock(t *testing.T) {
	mr := miniredis.RunT(t)
	f := newGuardOn(t, mr, "node-a", t0, true)
	f.g.Track("s1")
	require.NoError(t, mr.Set("mode:s1", "online"))
	f.g.poll(t.Context())
	assert.Equal(t, Bedrock, f.g.ProfileOf("s1"))
}

func TestPauseOnlyAffectsJavaOffline(t *testing.T) {
	f, mr := newGuard(t)
	s := tableSettings
	s.JavaOnline.Mitigation = true
	f.useSettings(s)
	f.g.Track("s1")
	setPause(t, mr, "s1", f.clk.now().Add(time.Hour))
	require.NoError(t, mr.Set("mode:s1", "offline"))
	f.g.poll(t.Context())
	assert.False(t, f.g.Filtering("s1"), "paused javaOffline")
	require.NoError(t, mr.Set("mode:s1", "online"))
	f.g.poll(t.Context())
	assert.True(t, f.g.Filtering("s1"), "a pause never touches javaOnline")
}

// Review Focus 5: a pause that cannot be read as one leaves the server protected.
func TestPauseExpiredOrGarbledMeansProtected(t *testing.T) {
	f, mr := newGuard(t)
	f.useSettings(tableSettings)
	f.g.Track("s1")
	setPause(t, mr, "s1", f.clk.now().Add(-time.Second))
	f.g.poll(t.Context())
	assert.True(t, f.g.Filtering("s1"), "until in the past")
	require.NoError(t, mr.Set("pause:s1", "not-json"))
	f.g.poll(t.Context())
	assert.True(t, f.g.Filtering("s1"), "not JSON")
}

func TestPauseUnreadableStoreMeansProtected(t *testing.T) {
	f, mr := newGuard(t)
	f.useSettings(tableSettings)
	f.g.Track("s1")
	mr.SetError("LOADING")
	f.g.poll(t.Context())
	assert.True(t, f.g.Filtering("s1"), "the store down from the start")

	mr.SetError("")
	setPause(t, mr, "s1", f.clk.now().Add(time.Hour))
	f.g.poll(t.Context())
	require.False(t, f.g.Filtering("s1"))
	mr.SetError("LOADING")
	f.g.poll(t.Context())
	assert.True(t, f.g.Filtering("s1"), "a store error reads as not paused")
}

func TestModeVerdictsRegisteredOnJavaOnly(t *testing.T) {
	mr := miniredis.RunT(t)
	j := newGuardOn(t, mr, "node-a", t0, false)
	n := newGuardOn(t, mr, "node-a", t0, true)
	require.NotNil(t, j.m.ModeVerdicts)
	assert.Nil(t, n.m.ModeVerdicts, "the NetherNet router never learns a mode")
	j.g.ObserveMode("s1", ModeOffline)
	j.g.ObserveMode("s1", ModeOnline)
	j.g.ObserveMode("s1", ModeOnline)
	j.settle()
	assert.Equal(t, 1.0, testutil.ToFloat64(j.m.ModeVerdicts.WithLabelValues("offline")))
	assert.Equal(t, 2.0, testutil.ToFloat64(j.m.ModeVerdicts.WithLabelValues("online")))
	assert.NotEmpty(t, series(t, j.reg, "mc_router_mode_verdicts_total"))
	n.g.ObserveMode("s1", ModeOffline) // a no-op, not a panic
	assert.Empty(t, series(t, n.reg, "nethernet_mode_verdicts_total"))
}

// src is the i-th distinct unknown source of a test.
func src(i int) string { return fmt.Sprintf("198.51.%d.%d", i/256%256, i%256) }

// tableGuard is a guard on the spec's profile defaults with gid warmed up.
func tableGuard(t *testing.T) (*guardFixture, *miniredis.Miniredis) {
	f, mr := newGuard(t)
	f.useSettings(tableSettings)
	f.warm(t, gid)
	require.Equal(t, 0, f.g.servers[gid].det.minute.warm, "the minute rule is warm too")
	return f, mr
}

func TestInSecondTriggerAtFourthSource(t *testing.T) {
	f, _ := tableGuard(t)
	for i := range 3 {
		f.g.Attempt(gid, src(i), false)
	}
	assert.False(t, f.g.UnderAttack(gid))
	f.g.Attempt(gid, src(3), false)
	assert.True(t, f.g.UnderAttack(gid), "the 4th source starts it, before any tick")
	assertGauge(t, 1, f.m.attackActive.WithLabelValues(gid, "false"))
	assert.Equal(t, f.clk.now(), f.g.servers[gid].det.since)
}

func TestInSecondTriggerJavaOnlineAtSixth(t *testing.T) {
	f, mr := newGuard(t)
	f.useSettings(tableSettings)
	f.g.Track(gid)
	require.NoError(t, mr.Set("mode:"+gid, "online"))
	f.g.poll(t.Context())
	f.warm(t, gid)
	require.Equal(t, JavaOnline, f.g.ProfileOf(gid))
	for i := range 5 {
		f.g.Attempt(gid, src(i), false)
	}
	assert.False(t, f.g.UnderAttack(gid))
	f.g.Attempt(gid, src(5), false)
	assert.True(t, f.g.UnderAttack(gid))
}

func TestInSecondTriggerSetsStartedDown(t *testing.T) {
	f, mr := tableGuard(t)
	mr.SetError("LOADING")
	f.g.save(t.Context()) // a second with only failed calls: the store is down
	f.second(t)
	f.flood(gid, 4)
	require.True(t, f.g.UnderAttack(gid))
	assertGauge(t, 1, f.m.attackStartedStoreDown.WithLabelValues(gid))
}

// #1923: on the old settings shape the in-second trigger starts attacks on
// exactly the seconds the end-of-second step alone would.
func TestInSecondTriggerMatchesEndOfSecond(t *testing.T) {
	r := rand.New(rand.NewPCG(1923, 1))
	xs := make([]int, 2000)
	for i := range xs {
		xs[i] = r.IntN(4)
		if r.IntN(40) == 0 { // a burst, often right at the threshold (about 8 on these baselines)
			xs[i] = 4 + r.IntN(10)
		}
	}

	f, _ := newGuard(t) // stage1: the legacy profile
	f.warm(t, gid)
	var withTrigger []int
	for i, x := range xs {
		was := f.g.UnderAttack(gid)
		for j := range x {
			f.g.Attempt(gid, src(j), false)
		}
		f.second(t)
		if !was && f.g.UnderAttack(gid) {
			withTrigger = append(withTrigger, i)
		}
	}

	d, now := newDetector(), t0
	for range warmupSeconds {
		now = now.Add(time.Second)
		d.step(0, 0, legacyProfile, now)
	}
	var endOfSecond []int
	for i, x := range xs {
		was := d.attack
		now = now.Add(time.Second)
		d.step(float64(x), 0, legacyProfile, now)
		if !was && d.attack {
			endOfSecond = append(endOfSecond, i)
		}
	}
	require.GreaterOrEqual(t, len(endOfSecond), 3, "the seeded counts must start several attacks")
	assert.Equal(t, endOfSecond, withTrigger)
}

func TestMinuteRuleCatchesDrip(t *testing.T) {
	f, _ := tableGuard(t)
	n := 0
	for i := 0; i < 60 && !f.g.UnderAttack(gid); i++ {
		if i%5 == 0 {
			f.g.Attempt(gid, src(n), false)
			n++
		}
		if !f.g.UnderAttack(gid) {
			f.second(t)
		}
	}
	assert.True(t, f.g.UnderAttack(gid))
	assert.Equal(t, 11, n, "the 11th distinct source within 60 s starts it")

	f, _ = newGuard(t)
	off := tableSettings
	off.JavaOffline.MinuteFloor = 0
	f.useSettings(off)
	f.warm(t, gid)
	for i := range 600 {
		if i%5 == 0 {
			f.g.Attempt(gid, src(i), false)
		}
		f.second(t)
		require.False(t, f.g.UnderAttack(gid), "MinuteFloor 0: the per-minute rule is off (second %d)", i)
	}
}

func TestQuietNeedsBothRules(t *testing.T) {
	f, _ := tableGuard(t)
	f.flood(gid, 20)
	require.True(t, f.g.UnderAttack(gid))
	f.second(t) // the burst second
	// the burst stays in the minute window through the 60th tick after it,
	// then 600 quiet seconds end the attack
	for k := 2; k < 660; k++ {
		f.second(t)
		require.True(t, f.g.UnderAttack(gid), "tick %d after the burst", k)
	}
	f.second(t)
	assert.False(t, f.g.UnderAttack(gid), "ended 600 s after both rules went quiet")
}

func TestWarmupBlocksInSecondTrigger(t *testing.T) {
	f, _ := newGuard(t)
	f.useSettings(tableSettings)
	f.g.Attempt(gid, "203.0.113.1", true)
	f.second(t) // past the restore read, in warm-up
	f.flood(gid, 50)
	assert.False(t, f.g.UnderAttack(gid))
	f.second(t)
	assert.False(t, f.g.UnderAttack(gid))
}

// Review Focus 4: a state saved before the per-minute rule existed restores
// the per-second baselines at once; the per-minute rule warms up on its own.
func TestRestoreOldStateWarmsMinuteRuleOnly(t *testing.T) {
	mr := miniredis.RunT(t)
	saved := t0.UnixMilli()
	require.NoError(t, mr.Set("state:mc-router:node-a:"+gid, fmt.Sprintf(
		`{"fm":1,"fv":1,"sm":1,"sv":1,"attack":false,"since":%d,"clear":0,"saved":%d,"startedDown":false}`, saved, saved)))
	f := newGuardOn(t, mr, "node-a", t0.Add(5*time.Second), false)
	f.useSettings(tableSettings)
	f.g.Attempt(gid, "203.0.113.1", true)
	f.second(t)
	d := f.g.servers[gid].det
	require.Equal(t, 0, d.warm, "the per-second rule is live at once")
	require.Positive(t, d.minute.warm, "the per-minute rule warms up")

	n := 0
	drip := func(i int) { // 30 sources a minute, never more than one a second
		if i%2 == 0 {
			f.g.Attempt(gid, src(n), false)
			n++
		}
	}
	for i := 2; i <= warmupSeconds; i++ {
		drip(i)
		require.False(t, f.g.UnderAttack(gid), "second %d of the minute warm-up", i)
		f.second(t)
	}
	for i := warmupSeconds + 1; i <= warmupSeconds+5 && !f.g.UnderAttack(gid); i++ {
		drip(i)
		f.second(t)
	}
	assert.True(t, f.g.UnderAttack(gid), "after its warm-up the per-minute rule triggers")
}

func TestClearRebuildsMinuteBaselines(t *testing.T) {
	f, mr := tableGuard(t)
	n := 0
	drip := func(i int) { // 15 sources a minute
		if i%4 == 0 {
			f.g.Attempt(gid, src(n), false)
			n++
		}
		f.second(t)
	}
	for i := range 60 + clearWindowSeconds {
		drip(i)
	}
	require.True(t, f.g.UnderAttack(gid), "15 a minute is over the javaOffline per-minute floor")
	setClear(t, mr, gid, f.clk.now())
	f.g.poll(t.Context())
	d := f.g.servers[gid].det
	require.False(t, f.g.UnderAttack(gid))
	assert.InDelta(t, 15, d.minute.fast.mean, 0.5)
	assert.InDelta(t, 15, d.minute.slow.mean, 0.5)
	for i := range 60 {
		drip(i)
		require.False(t, f.g.UnderAttack(gid), "a following minute of 15 (second %d)", i)
	}
}

// onlineServer is a Java guard whose s1 the store says is online, read by a poll.
func onlineServer(t *testing.T) (*guardFixture, *miniredis.Miniredis) {
	f, mr := newGuard(t)
	f.g.Track("s1")
	require.NoError(t, mr.Set("mode:s1", "online"))
	f.g.poll(t.Context())
	require.Equal(t, JavaOnline, f.g.ProfileOf("s1"))
	return f, mr
}

// Review F1: a failed offline write neither uses up the hourly throttle nor
// lets the next poll put the store's stale online back.
func TestModeFailedOfflineWriteHoldsAndRetries(t *testing.T) {
	f, mr := onlineServer(t)
	mr.Server().SetPreHook(func(p *mrserver.Peer, cmd string, _ ...string) bool {
		if cmd == "EVAL" {
			p.WriteError("ERR write refused")
			return true
		}
		return false
	})
	f.g.ObserveMode("s1", ModeOffline)
	f.settle()
	f.g.poll(t.Context())
	assert.Equal(t, JavaOffline, f.g.ProfileOf("s1"), "the store's stale online does not undo an unwritten offline verdict")

	mr.Server().SetPreHook(nil)
	f.clk.advance(10 * time.Minute)
	f.g.ObserveMode("s1", ModeOffline)
	f.settle()
	v, _ := mr.Get("mode:s1")
	assert.Equal(t, "offline", v, "the next verdict writes again")
	f.g.poll(t.Context())
	assert.Equal(t, JavaOffline, f.g.ProfileOf("s1"))
}

// Review F1: a poll that reads online while the offline write is in flight, or
// whose read began before the write landed, keeps javaOffline.
func TestModePollRacingTheWriteKeepsOffline(t *testing.T) {
	f, mr := onlineServer(t)
	entered, release := make(chan struct{}), make(chan struct{})
	mr.Server().SetPreHook(func(_ *mrserver.Peer, cmd string, _ ...string) bool {
		if cmd == "EVAL" {
			close(entered)
			<-release
		}
		return false
	})
	f.g.ObserveMode("s1", ModeOffline)
	<-entered
	f.g.poll(t.Context())
	assert.Equal(t, JavaOffline, f.g.ProfileOf("s1"), "the write is in flight")
	close(release)
	f.settle()
	f.g.poll(t.Context())
	assert.Equal(t, JavaOffline, f.g.ProfileOf("s1"), "the store reads offline")

	// the read comes back with the old online after the write landed: the MGET
	// answers online, and the write is confirmed before the poll applies it
	f, mr = onlineServer(t)
	f.clk.advance(2 * modeWriteEvery)
	entered, release = make(chan struct{}), make(chan struct{})
	mr.Server().SetPreHook(func(p *mrserver.Peer, cmd string, args ...string) bool {
		switch cmd {
		case "EVAL":
			close(entered)
			<-release
		case "MGET":
			close(release)
			f.settle()
			p.WriteLen(len(args))
			for _, k := range args {
				if strings.HasPrefix(k, "mode:") {
					p.WriteBulk("online")
				} else {
					p.WriteNull()
				}
			}
			return true
		}
		return false
	})
	f.g.ObserveMode("s1", ModeOffline)
	<-entered
	f.g.poll(t.Context())
	assert.Equal(t, JavaOffline, f.g.ProfileOf("s1"), "a read older than the confirmed write")
}

// Review F3: in the second the store recovers, an answered call means the
// attack did not start with the store down.
func TestInSecondTriggerInTheRecoverySecond(t *testing.T) {
	f, mr := tableGuard(t)
	mr.SetError("LOADING")
	f.g.save(t.Context())
	f.second(t)
	require.True(t, f.g.down)
	mr.SetError("")
	_, _ = f.g.st.KnownGood(t.Context(), "1.2.3.4")
	f.flood(gid, 4)
	require.True(t, f.g.UnderAttack(gid))
	assertGauge(t, 0, f.m.attackStartedStoreDown.WithLabelValues(gid))
	f.second(t)
	assertGauge(t, 0, f.m.attackStartedStoreDown.WithLabelValues(gid), "the tick agrees")
}

// Review F4: the minute window stops growing at its cap; the per-second rule
// still counts every source.
func TestMinuteWindowCapped(t *testing.T) {
	f, _ := tableGuard(t)
	for i := range minuteCap + 500 {
		f.g.Attempt(gid, src(i), false)
	}
	assert.Len(t, f.g.servers[gid].minute, minuteCap)
	assert.True(t, f.g.UnderAttack(gid))
	f.second(t)
	assert.Equal(t, float64(minuteCap+500), f.lastX(gid))
	assert.Equal(t, 1.0, testutil.ToFloat64(f.m.flaggedSeconds.WithLabelValues(gid)))
}

// Re-review N1: after a failed offline write, a later online verdict (the
// owner turned online-mode back on) lets the store's online through again.
func TestModeOnlineVerdictEndsAFailedOfflineHold(t *testing.T) {
	f, mr := onlineServer(t)
	evals := 0
	mr.Server().SetPreHook(func(p *mrserver.Peer, cmd string, _ ...string) bool {
		if cmd == "EVAL" {
			if evals++; evals == 1 {
				p.WriteError("ERR write refused")
				return true
			}
		}
		return false
	})
	f.g.ObserveMode("s1", ModeOffline)
	f.settle()
	f.g.poll(t.Context())
	require.Equal(t, JavaOffline, f.g.ProfileOf("s1"), "held while the offline write is unconfirmed")
	f.g.ObserveMode("s1", ModeOnline)
	assert.Equal(t, JavaOffline, f.g.ProfileOf("s1"), "an online verdict still reaches memory only from the store")
	f.settle()
	f.g.poll(t.Context())
	assert.Equal(t, JavaOnline, f.g.ProfileOf("s1"))
	v, _ := mr.Get("mode:s1")
	assert.Equal(t, "online", v, "the poll did not retry the stale offline write")
}

// Re-review N3: the mode write runs off the join path, so it outlasts the
// 20 ms lookup budget.
func TestModeWriteOutlastsTheLookupBudget(t *testing.T) {
	f, mr := newGuard(t)
	f.g.st.timeout = storeTimeout // the real 20 ms budget
	mr.Server().SetPreHook(func(_ *mrserver.Peer, cmd string, _ ...string) bool {
		if cmd == "EVAL" {
			time.Sleep(100 * time.Millisecond)
		}
		return false
	})
	f.g.ObserveMode("s1", ModeOffline)
	f.settle()
	v, _ := mr.Get("mode:s1")
	assert.Equal(t, "offline", v)
}

// Re-review 2, R1 (probe P1): offline, then online, then a newer offline that
// hits the throttle while the first offline write is still in flight. The
// newest verdict is offline, so a poll reading the store's online keeps
// javaOffline, whether the first write then fails or succeeds.
func TestModeThrottledOfflineAfterOnlineRearmsTheHold(t *testing.T) {
	for _, fails := range []bool{true, false} {
		f, mr := onlineServer(t)
		entered, release := make(chan struct{}), make(chan struct{})
		var evals atomic.Int32
		mr.Server().SetPreHook(func(p *mrserver.Peer, cmd string, _ ...string) bool {
			if cmd != "EVAL" || evals.Add(1) != 1 {
				return false
			}
			close(entered)
			<-release
			if fails {
				p.WriteError("ERR write refused")
				return true
			}
			return false
		})
		f.g.ObserveMode("s1", ModeOffline)
		<-entered
		f.g.ObserveMode("s1", ModeOnline)
		f.clk.advance(time.Minute)
		f.g.ObserveMode("s1", ModeOffline) // throttled: the first write holds the slot
		f.g.poll(t.Context())
		assert.Equal(t, JavaOffline, f.g.ProfileOf("s1"), "fails=%v: polled while the first write is in flight", fails)
		close(release)
		f.settle()
		f.g.poll(t.Context())
		assert.Equal(t, JavaOffline, f.g.ProfileOf("s1"), "fails=%v: polled after the first write ended", fails)
		f.clk.advance(30 * time.Minute)
		f.g.poll(t.Context())
		assert.Equal(t, JavaOffline, f.g.ProfileOf("s1"), "fails=%v: 30 min later", fails)
	}
}

// DEVIATIONS #1961: a session that overlaps an attack never mints known-good,
// whether the attack is still on or ended before the session did.
func TestGuardAttackDuring(t *testing.T) {
	f, mr := newGuard(t)
	f.warm(t, gid)
	before := f.clk.now()
	f.second(t)
	assert.False(t, f.g.AttackDuring(t.Context(), gid, before), "no attack yet")

	f.g.ForceAttackForTest(gid)
	f.second(t)
	assert.True(t, f.g.AttackDuring(t.Context(), gid, before), "an attack that is on")

	setClear(t, mr, gid, f.clk.now())
	f.g.poll(t.Context())
	require.False(t, f.g.UnderAttack(gid))
	f.second(t)
	assert.True(t, f.g.AttackDuring(t.Context(), gid, before), "an attack that ended during the session")
	assert.False(t, f.g.AttackDuring(t.Context(), gid, f.clk.now()), "a session that began after it ended")
	assert.False(t, f.g.AttackDuring(t.Context(), "srv-unknown", before), "a server this replica never saw")
}

const seenKey = "atkseen:mc-router:" + gid

func msValue(at time.Time) string { return strconv.FormatInt(at.UnixMilli(), 10) }

// DEVIATIONS #1961: a replica records an attack its own detector sees, for 7
// days, at each save; a replica that only follows another's attack writes nothing.
func TestGuardRecordsAnAttackItSees(t *testing.T) {
	a, mr := attackingReplica(t)
	v, _ := mr.Get(seenKey)
	assert.Equal(t, msValue(a.clk.now()), v, "the save's time, unix ms")
	assert.Equal(t, 7*24*time.Hour, mr.TTL(seenKey))

	mr.Del(seenKey)
	b := sharedReplica(t, mr, a.clk.now())
	b.g.save(t.Context())
	require.True(t, b.g.UnderAttack(gid))
	b.second(t)
	b.g.save(t.Context())
	assert.False(t, mr.Exists(seenKey), "B followed A's attack and records nothing of its own")
}

// Review I1: another replica's attack that ended during the session, read
// from the store by a replica with no detector entry for the server.
func TestAttackDuringAnotherReplicasAttackOnAReplicaWithNoEntry(t *testing.T) {
	a, mr := newGuard(t)
	a.warm(t, gid)
	b := newGuardOn(t, mr, "node-b", a.clk.now(), false)
	b.g.Track(gid)
	began := b.clk.now()
	a.g.ForceAttackForTest(gid)
	a.second(t)
	a.g.save(t.Context())
	b.g.SaveForTest(t.Context())
	require.True(t, b.g.UnderAttack(gid))
	mr.Del(sharedKey)
	b.clk.advance(time.Minute)
	b.g.SaveForTest(t.Context())
	require.False(t, b.g.UnderAttack(gid), "A's attack is over")
	require.NotContains(t, b.g.servers, gid, "B has no detector entry for the server")
	assert.True(t, b.g.AttackDuring(t.Context(), gid, began))
}

// Review I2: an attack already on when the session began, and over before an
// in-place handover, still counts in the next process.
func TestAttackDuringSurvivesAHandover(t *testing.T) {
	a, mr := newGuard(t)
	a.warm(t, gid)
	a.g.ForceAttackForTest(gid)
	a.second(t)
	a.clk.advance(5 * time.Second)
	began := a.clk.now()
	for i := 1; a.g.UnderAttack(gid); i++ {
		a.second(t)
		if i%10 == 0 {
			a.g.periodicSave(t.Context())
		}
	}
	a.second(t)
	require.True(t, a.g.AttackDuring(t.Context(), gid, began), "the old process remembers")
	require.NoError(t, a.g.SaveNow(t.Context()))

	next := newGuardOn(t, mr, "node-a", a.clk.now().Add(time.Second), false)
	next.g.Track(gid)
	require.NoError(t, next.g.Reload(t.Context()))
	next.second(t)
	assert.True(t, next.g.AttackDuring(t.Context(), gid, began))
}

// A session that began after the recorded attack overlaps nothing; one that
// began at the recorded time does.
func TestAttackDuringASessionAfterTheRecordedAttack(t *testing.T) {
	a, mr := attackingReplica(t)
	b := newGuardOn(t, mr, "node-b", a.clk.now().Add(time.Second), false)
	assert.False(t, b.g.AttackDuring(t.Context(), gid, a.clk.now().Add(time.Millisecond)))
	assert.True(t, b.g.AttackDuring(t.Context(), gid, a.clk.now()))
}

// A store read error skips the mint (a pass is a bonus, a wrong pass is the
// bug), and is counted.
func TestAttackDuringStoreErrorSkipsTheMint(t *testing.T) {
	mr := miniredis.RunT(t)
	b := newGuardOn(t, mr, "node-b", t0, false)
	mr.SetError("LOADING")
	assert.True(t, b.g.AttackDuring(t.Context(), gid, t0))
	assert.Equal(t, 1.0, testutil.ToFloat64(b.m.storeErrors.WithLabelValues("attack_seen_read")))
}

// An attack that ends between two saves is recorded at the next one, so a
// session that began on another replica after the last save still counts.
func TestAttackDuringAnAttackThatEndedBetweenSaves(t *testing.T) {
	a, mr := attackingReplica(t)
	a.clk.advance(5 * time.Second)
	b := newGuardOn(t, mr, "node-b", a.clk.now(), false)
	began := b.clk.now()
	setClear(t, mr, gid, a.clk.now())
	a.g.poll(t.Context())
	require.False(t, a.g.UnderAttack(gid))
	a.second(t)
	a.g.save(t.Context())
	assert.True(t, b.g.AttackDuring(t.Context(), gid, began))
}

// Review M1: a session that began in an attack's last second, after the last
// tick that saw it, overlaps it, whether a clear or quiet seconds end it.
func TestAttackDuringASessionInTheAttacksLastSecond(t *testing.T) {
	t.Run("clear", func(t *testing.T) {
		f, mr := newGuard(t)
		f.warm(t, gid)
		f.g.ForceAttackForTest(gid)
		f.second(t)
		f.clk.advance(500 * time.Millisecond)
		began := f.clk.now()
		setClear(t, mr, gid, f.clk.now())
		f.g.poll(t.Context())
		f.second(t)
		require.False(t, mr.Exists(seenKey), "no save: the local check alone")
		assert.True(t, f.g.AttackDuring(t.Context(), gid, began))
	})
	t.Run("quiet seconds", func(t *testing.T) {
		f, mr := newGuard(t)
		f.warm(t, gid)
		f.g.ForceAttackForTest(gid)
		last := f.clk.now()
		for f.g.UnderAttack(gid) {
			last = f.clk.now()
			f.second(t)
		}
		require.False(t, mr.Exists(seenKey), "no save: the local check alone")
		assert.True(t, f.g.AttackDuring(t.Context(), gid, last.Add(500*time.Millisecond)))
	})
}

// A failed atkseen write after the attack ended is retried at the next save.
func TestGuardRetriesAFailedAttackSeenWrite(t *testing.T) {
	a, mr := attackingReplica(t)
	a.clk.advance(5 * time.Second)
	began := a.clk.now()
	setClear(t, mr, gid, a.clk.now())
	a.g.poll(t.Context())
	mr.SetError("LOADING")
	a.g.save(t.Context())
	mr.SetError("")
	a.clk.advance(10 * time.Second)
	a.g.save(t.Context())
	b := newGuardOn(t, mr, "node-b", a.clk.now(), false)
	assert.True(t, b.g.AttackDuring(t.Context(), gid, began))
}

// Re-review N1 (R4): a replica with an entry followed another replica's attack,
// and that replica vanished before it recorded the end (a pod roll or crash):
// only this replica's own stamp of the shared attack covers the session.
func TestAttackDuringASharedAttackWhoseWriterVanished(t *testing.T) {
	a, mr := attackingReplica(t)
	b := sharedReplica(t, mr, a.clk.now())
	b.g.save(t.Context())
	require.True(t, b.g.UnderAttack(gid))
	b.clk.advance(2 * time.Second)
	began := b.clk.now()
	b.second(t)
	mr.Del(sharedKey) // A is gone: its key lapses, its end was never recorded
	b.clk.advance(30 * time.Second)
	b.g.save(t.Context())
	require.False(t, b.g.UnderAttack(gid))
	assert.True(t, b.g.AttackDuring(t.Context(), gid, began))
}

// Re-review N1 (R5): an attack restored from the saved state that started after
// the session began counts even when its record was lost.
func TestAttackDuringARestoredStartWithNoRecord(t *testing.T) {
	mr := miniredis.RunT(t)
	began, start := t0, t0.Add(time.Minute)
	b, _ := json.Marshal(savedState{Since: start.UnixMilli(), Saved: start.Add(5 * time.Minute).UnixMilli(), M: true})
	require.NoError(t, mr.Set("state:mc-router:node-a:"+gid, string(b)))
	f := newGuardOn(t, mr, "node-a", t0.Add(10*time.Minute), false)
	f.g.Track(gid)
	require.NoError(t, f.g.Reload(t.Context()))
	f.second(t)
	require.False(t, f.g.UnderAttack(gid))
	require.False(t, mr.Exists(seenKey))
	assert.True(t, f.g.AttackDuring(t.Context(), gid, began))
}

// Controller ruling RA: kg: is shared by both routers and a crossplay server
// routes on both under one id, so an attack either router recorded stops the
// mint on both.
func TestAttackDuringReadsBothRoutersRecords(t *testing.T) {
	for _, writerNetherNet := range []bool{true, false} {
		mr := miniredis.RunT(t)
		w := newGuardOn(t, mr, "node-a", t0, writerNetherNet)
		w.g.ForceAttackForTest(gid)
		require.NoError(t, w.g.save(t.Context()))
		r := newGuardOn(t, mr, "node-b", t0.Add(time.Second), !writerNetherNet)
		assert.True(t, r.g.AttackDuring(t.Context(), gid, t0), "writer on NetherNet: %v", writerNetherNet)
		assert.False(t, r.g.AttackDuring(t.Context(), gid, t0.Add(time.Millisecond)), "a later session mints")
	}
}

// Re-review N6: a failed save names each write that failed, so the handover's
// warning tells a lost state write from a lost attack record.
func TestGuardSaveNowNamesTheFailedWrites(t *testing.T) {
	f, mr := newGuard(t)
	f.warm(t, gid)
	f.g.ForceAttackForTest(gid)
	mr.SetError("LOADING")
	err := f.g.SaveNow(t.Context())
	for _, w := range []string{"the state write", "the shared attack write", "the attack record write"} {
		assert.ErrorContains(t, err, w)
	}
}

// Re-review 2, R2-2: an unreadable record skips the mint.
func TestAttackDuringUnreadableRecordSkipsTheMint(t *testing.T) {
	f, mr := newGuard(t)
	require.NoError(t, mr.Set("atkseen:nethernet:"+gid, "garbage"))
	assert.True(t, f.g.AttackDuring(t.Context(), gid, t0), "unparseable fails closed")
}

// Re-review 2, R2-3: the newer of the two routers' records decides, in either order.
func TestAttackDuringTakesTheNewerRecord(t *testing.T) {
	for _, newer := range []string{"mc-router", "nethernet"} {
		f, mr := newGuard(t)
		older := map[string]string{"mc-router": "nethernet", "nethernet": "mc-router"}[newer]
		require.NoError(t, mr.Set("atkseen:"+newer+":"+gid, msValue(t0)))
		require.NoError(t, mr.Set("atkseen:"+older+":"+gid, msValue(t0.Add(-time.Second))))
		assert.True(t, f.g.AttackDuring(t.Context(), gid, t0), "newer on %s", newer)
	}
}

// Re-review 2, R2-4: an unreadable record is counted on its own op, which does
// not feed the store-down judgement, and logged once per server per save interval.
func TestAttackDuringUnreadableRecordIsCountedAndLoggedOncePerInterval(t *testing.T) {
	hook := logrustest.NewGlobal()
	t.Cleanup(func() { logrus.StandardLogger().ReplaceHooks(make(logrus.LevelHooks)) })
	f, mr := newGuard(t)
	require.NoError(t, mr.Set("atkseen:mc-router:"+gid, "garbage"))
	require.NoError(t, mr.Set("atkseen:mc-router:srv-2", "garbage"))
	logged := func() (n int) {
		for _, e := range hook.AllEntries() {
			if strings.Contains(e.Message, "unreadable attack record") {
				n++
			}
		}
		return n
	}
	for range 3 {
		f.g.AttackDuring(t.Context(), gid, t0)
	}
	f.g.AttackDuring(t.Context(), "srv-2", t0)
	assert.Equal(t, 4.0, testutil.ToFloat64(f.m.storeErrors.WithLabelValues("attack_seen_parse")))
	assert.Equal(t, 2, logged(), "once per record")
	_, failed := f.g.st.callsSoFar()
	assert.Zero(t, failed, "a bad value is not a store outage")

	f.g.st.parseLogged["atkseen:mc-router:"+gid] = time.Now().Add(-saveEvery)
	f.g.AttackDuring(t.Context(), gid, t0)
	assert.Equal(t, 3, logged(), "again after the save interval")
}

// Re-review 2, R2-5: a Reload whose restore was done but whose closing save
// failed says so, so the handover warning does not claim nothing was restored.
func TestGuardReloadTellsAFailedClosingSaveFromAFailedRestore(t *testing.T) {
	a, mr := newGuard(t)
	a.warm(t, gid)
	a.g.ForceAttackForTest(gid)
	require.NoError(t, a.g.SaveNow(t.Context()))

	b := newGuardOn(t, mr, "node-a", a.clk.now().Add(time.Second), false)
	b.g.Track(gid)
	mr.Server().SetPreHook(func(p *mrserver.Peer, cmd string, _ ...string) bool {
		if cmd == "SET" {
			p.WriteError("ERR write refused")
			return true
		}
		return false
	})
	err := b.g.Reload(t.Context())
	require.ErrorIs(t, err, ErrRestoredButNotSaved)
	assert.True(t, b.g.UnderAttack(gid), "the state was restored")

	mr.Server().SetPreHook(nil)
	mr.SetError("store down")
	assert.NotErrorIs(t, b.g.Reload(t.Context()), ErrRestoredButNotSaved)
}
