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
