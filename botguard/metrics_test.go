package botguard

import (
	"testing"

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
