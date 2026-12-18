// Package lobby is the lobby routing shared by mc-router (Java) and the
// NetherNet router (Bedrock): the join tables, the lobby health checker and
// the lobby metrics (contract C4).
package lobby

import "github.com/prometheus/client_golang/prometheus"

const healthyHelp = "1 while this replica's last health checks of the lobby passed (the lobby is routable), else 0."

// Metrics are the lobby series of one router. lobby_healthy has no prefix and
// a router label ("mc-router" | "nethernet-router"), so the API reads both
// routers' series by one name; the rest are named <prefix>_lobby_*. Every
// lobby label is "waiting" or "bot".
type Metrics struct {
	Healthy *prometheus.GaugeVec // lobby
	// Routes is lobby; Fallbacks lobby, reason; Checks lobby, result;
	// FailWrites lobby (failure-memory writes).
	Routes, Fallbacks, Checks, FailWrites *prometheus.CounterVec
	Switch                                *prometheus.GaugeVec // lobby: 1 or 0, from settings
}

// fallbackReasons are the lobby_fallbacks_total label sets each router can
// count, by metric prefix then lobby: NewMetrics creates them at 0, so a first
// hit is an increase from 0 for the alerts (uniz-lobby-alerts.yml). Keep them
// in step with server/lobbyjoin.go (Java) and nethernet/lobbyjoin.go (Bedrock).
// The Java bot lobby never counts switch or canary (M-2 ruling) and has no
// failure memory or loop count.
var fallbackReasons = map[string]map[string][]string{
	"mc_router": {
		"waiting": {"switch", "canary", "version", "health", "source", "name", "store_error", "failure_memory", "loop_guard", "dial"},
		"bot":     {"version", "health", "source", "name", "store_error", "rate_limit", "dial"},
	},
	"nethernet": {
		"waiting": {"switch", "canary", "health", "identity", "dial", "store_error", "failure_memory", "loop_guard"},
	},
}

func NewMetrics(reg prometheus.Registerer, router, prefix string) *Metrics {
	lobby := []string{"lobby"}
	m := &Metrics{
		Healthy: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "lobby_healthy", Help: healthyHelp,
			ConstLabels: prometheus.Labels{"router": router}}, lobby),
		Routes: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: prefix, Name: "lobby_routes_total",
			Help: "Joins routed to the lobby."}, lobby),
		Fallbacks: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: prefix, Name: "lobby_fallbacks_total",
			Help: "Joins the lobby table chose that got today's behaviour instead, by the condition that failed."},
			[]string{"lobby", "reason"}),
		Checks: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: prefix, Name: "lobby_health_checks_total",
			Help: "Lobby health checks by result."}, []string{"lobby", "result"}),
		Switch: prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: prefix, Name: "lobby_switch",
			Help: "1 while the lobby's switch is on in settings, else 0."}, lobby),
		FailWrites: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: prefix, Name: "lobby_failure_memory_writes_total",
			Help: "Lobby failure-memory entries written."}, lobby),
	}
	reg.MustRegister(m.Healthy, m.Routes, m.Fallbacks, m.Checks, m.Switch, m.FailWrites)
	for lb, reasons := range fallbackReasons[prefix] {
		for _, r := range reasons {
			m.Fallbacks.WithLabelValues(lb, r)
		}
	}
	return m
}
