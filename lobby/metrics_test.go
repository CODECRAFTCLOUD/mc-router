package lobby

import (
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHealthyGaugeLabels(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg, "nethernet-router", "nethernet")
	m.Healthy.WithLabelValues("waiting").Set(1)
	require.NoError(t, testutil.GatherAndCompare(reg, strings.NewReader(`
# HELP lobby_healthy `+healthyHelp+`
# TYPE lobby_healthy gauge
lobby_healthy{lobby="waiting",router="nethernet-router"} 1
`), "lobby_healthy"))

	m.Routes.WithLabelValues("waiting").Inc()
	m.Fallbacks.WithLabelValues("waiting", "health").Inc()
	m.Checks.WithLabelValues("waiting", "ok").Inc()
	m.Switch.WithLabelValues("waiting").Set(1)
	m.FailWrites.WithLabelValues("waiting").Inc()
	mfs, err := reg.Gather()
	require.NoError(t, err)
	var names []string
	for _, mf := range mfs {
		names = append(names, mf.GetName())
	}
	assert.ElementsMatch(t, []string{
		"lobby_healthy",
		"nethernet_lobby_routes_total",
		"nethernet_lobby_fallbacks_total",
		"nethernet_lobby_health_checks_total",
		"nethernet_lobby_switch",
		"nethernet_lobby_failure_memory_writes_total",
	}, names)
}

// Every fallback series an alert reads exists at 0 on a fresh registry, so a
// first hit is an increase from 0 (Prometheus increase() never sees the hit
// that creates a series).
func TestFallbacksStartAtZero(t *testing.T) {
	cases := map[string]struct {
		router, prefix string
		want           map[string][]string
	}{
		"mc-router": {"mc-router", "mc_router", map[string][]string{
			"waiting": {"switch", "canary", "version", "health", "source", "name", "store_error", "failure_memory", "loop_guard", "dial"},
			"bot":     {"version", "health", "source", "name", "store_error", "rate_limit", "dial"},
		}},
		"nethernet-router": {"nethernet-router", "nethernet", map[string][]string{
			"waiting": {"switch", "canary", "health", "identity", "dial", "store_error", "failure_memory", "loop_guard"},
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			reg := prometheus.NewRegistry()
			NewMetrics(reg, tc.router, tc.prefix)
			mfs, err := reg.Gather()
			require.NoError(t, err)
			got := map[string][]string{}
			for _, mf := range mfs {
				if mf.GetName() != tc.prefix+"_lobby_fallbacks_total" {
					continue
				}
				for _, s := range mf.GetMetric() {
					l := map[string]string{}
					for _, lp := range s.GetLabel() {
						l[lp.GetName()] = lp.GetValue()
					}
					assert.Equal(t, 0.0, s.GetCounter().GetValue())
					got[l["lobby"]] = append(got[l["lobby"]], l["reason"])
				}
			}
			require.Len(t, got, len(tc.want))
			for lb, reasons := range tc.want {
				assert.ElementsMatch(t, reasons, got[lb], lb)
			}
		})
	}
}
