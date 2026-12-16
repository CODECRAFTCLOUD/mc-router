package botguard

import (
	"fmt"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// series returns the label sets of every series of the named metric family.
func series(t *testing.T, reg *prometheus.Registry, name string) []map[string]string {
	t.Helper()
	mfs, err := reg.Gather()
	require.NoError(t, err)
	var out []map[string]string
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.GetMetric() {
			ls := map[string]string{}
			for _, l := range m.GetLabel() {
				ls[l.GetName()] = l.GetValue()
			}
			out = append(out, ls)
		}
	}
	return out
}

func serverIDs(t *testing.T, reg *prometheus.Registry) map[string]int {
	t.Helper()
	mfs, err := reg.Gather()
	require.NoError(t, err)
	ids := map[string]int{}
	for _, mf := range mfs {
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "server_id" {
					ids[l.GetValue()]++
				}
			}
		}
	}
	return ids
}

func TestMetricsForgetDeletesEverySeries(t *testing.T) {
	for _, nethernet := range []bool{false, true} {
		mr := miniredis.RunT(t)
		f := newGuardOn(t, mr, "node-a", t0, nethernet)
		f.warm(t, gid)
		f.warm(t, "srv-2")
		f.flood(gid, 20)
		f.g.Attempt(gid, "203.0.113.1", true)
		f.second(t)
		require.True(t, f.g.UnderAttack(gid))
		f.m.KnownGoodAdded.WithLabelValues(gid).Inc()
		if nethernet {
			f.m.JoinAttempts.WithLabelValues(gid, "unknown", "legacy").Inc()
			assert.Nil(t, f.m.BotChallenge, "the challenge series is mc-router's")
		} else {
			f.m.BotChallenge.WithLabelValues(gid, "kicked").Inc()
		}
		require.Greater(t, serverIDs(t, f.reg)[gid], 0)

		f.g.Forget(gid)
		ids := serverIDs(t, f.reg)
		assert.Zero(t, ids[gid], "nethernet=%v: no series left for the forgotten server", nethernet)
		assert.Greater(t, ids["srv-2"], 0, "other servers keep theirs")
		assert.False(t, f.g.UnderAttack(gid))
		_, kept := f.g.servers[gid]
		assert.False(t, kept)
	}
}

func TestMetricsStoreDownLabelSwapsSeries(t *testing.T) {
	f, mr := newGuard(t)
	f.warm(t, gid)
	f.g.ForceAttackForTest(gid)
	f.second(t)
	assert.Equal(t, []map[string]string{{"server_id": gid, "store_down": "false"}},
		series(t, f.reg, "mc_router_bot_attack_active"))

	mr.SetError("LOADING")
	f.g.save(t.Context())
	f.second(t)
	assert.Equal(t, []map[string]string{{"server_id": gid, "store_down": "true"}},
		series(t, f.reg, "mc_router_bot_attack_active"), "the old series is deleted")

	mr.SetError("")
	for range storeUpAfter {
		f.g.save(t.Context())
		f.second(t)
	}
	assert.Equal(t, []map[string]string{{"server_id": gid, "store_down": "false"}},
		series(t, f.reg, "mc_router_bot_attack_active"))
}

func TestMetricsAttackStartedStoreDownIsFixedForTheEpisode(t *testing.T) {
	f, mr := newGuard(t)
	f.warm(t, gid)
	mr.SetError("LOADING")
	f.g.save(t.Context())
	f.flood(gid, 20)
	f.second(t)
	require.True(t, f.g.UnderAttack(gid))
	started := f.m.attackStartedStoreDown.WithLabelValues(gid)
	assertGauge(t, 1, started)

	mr.SetError("")
	f.g.save(t.Context())
	f.flood(gid, 20)
	f.second(t)
	assertGauge(t, 1, started, "the store came back during the episode")

	for range attackEndQuietSeconds {
		f.second(t)
	}
	require.False(t, f.g.UnderAttack(gid))
	assertGauge(t, 0, started, "the episode ended")
}

func assertGauge(t *testing.T, want float64, g prometheus.Gauge, msg ...any) {
	t.Helper()
	assert.Equal(t, want, testutil.ToFloat64(g), msg...)
}

func TestFilteringGaugeFollowsProfileAndPause(t *testing.T) {
	f, mr := tableGuard(t)
	assertGauge(t, 1, f.m.filtering.WithLabelValues(gid))
	setPause(t, mr, gid, f.clk.now().Add(time.Hour))
	f.g.poll(t.Context())
	f.second(t)
	assertGauge(t, 0, f.m.filtering.WithLabelValues(gid), "paused")
	mr.Del("pause:" + gid)
	f.g.poll(t.Context())
	f.second(t)
	assertGauge(t, 1, f.m.filtering.WithLabelValues(gid), "the pause key deleted")
}

func TestProfileGaugeMovesWithMode(t *testing.T) {
	f, _ := tableGuard(t)
	assert.Equal(t, []map[string]string{{"server_id": gid, "profile": "javaOffline"}}, series(t, f.reg, "mc_router_bot_profile"))
	assertGauge(t, 1, f.m.profile.WithLabelValues(gid, "javaOffline"))
	f.g.ObserveMode(gid, ModeOnline)
	f.settle()
	f.g.poll(t.Context())
	f.second(t)
	assert.Equal(t, []map[string]string{{"server_id": gid, "profile": "javaOnline"}}, series(t, f.reg, "mc_router_bot_profile"),
		"the old profile's series is gone")
	assertGauge(t, 1, f.m.profile.WithLabelValues(gid, "javaOnline"))
}

func TestForgetDeletesProfileAndFiltering(t *testing.T) {
	for _, nethernet := range []bool{false, true} {
		mr := miniredis.RunT(t)
		f := newGuardOn(t, mr, "node-a", t0, nethernet)
		f.warm(t, gid)
		f.warm(t, "srv-2")
		prefix := "mc_router"
		if nethernet {
			prefix = "nethernet"
		}
		require.Len(t, series(t, f.reg, prefix+"_bot_filtering"), 2)
		require.Len(t, series(t, f.reg, prefix+"_bot_profile"), 2)
		f.g.Forget(gid)
		assert.Equal(t, []map[string]string{{"server_id": "srv-2"}}, series(t, f.reg, prefix+"_bot_filtering"), "nethernet=%v", nethernet)
		assert.Len(t, series(t, f.reg, prefix+"_bot_profile"), 1, "nethernet=%v", nethernet)
		assert.Equal(t, "srv-2", series(t, f.reg, prefix+"_bot_profile")[0]["server_id"])
	}
}

func TestMitigationGaugeJavaIsEitherJavaProfile(t *testing.T) {
	f, mr := newGuard(t)
	for _, c := range []struct {
		offline, online bool
		want            float64
	}{{false, false, 0}, {true, false, 1}, {false, true, 1}, {true, true, 1}} {
		require.NoError(t, mr.Set("settings", fmt.Sprintf(
			`{"profiles":{"javaOffline":{"mitigation":%v},"javaOnline":{"mitigation":%v},"bedrock":{"mitigation":true}}}`, c.offline, c.online)))
		f.g.poll(t.Context())
		assertGauge(t, c.want, f.m.mitigationEnabled, "javaOffline %v, javaOnline %v", c.offline, c.online)
	}
}
