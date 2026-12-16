package botguard

import "github.com/prometheus/client_golang/prometheus"

var scoreBuckets = []float64{0, 1, 2, 3, 4, 5, 6, 8, 10, 15, 20, 30, 50, 100}

// Metrics are the bot-join series of one router, named <prefix>_<name>
// (prefix "mc_router" or "nethernet"). Per-server series are kept as *Vec so
// Forget can delete them. The exported fields are the ones the routers write
// themselves; the Guard and the Store write the rest.
type Metrics struct {
	nethernet bool

	attackActive           *prometheus.GaugeVec     // server_id, store_down
	attackStartedStoreDown *prometheus.GaugeVec     // server_id
	filtering              *prometheus.GaugeVec     // server_id
	profile                *prometheus.GaugeVec     // server_id, profile
	attackSeconds          *prometheus.CounterVec   // server_id
	flaggedSeconds         *prometheus.CounterVec   // server_id
	unknownSources         *prometheus.HistogramVec // server_id
	botScore               *prometheus.HistogramVec // server_id
	mitigationEnabled      prometheus.Gauge
	storeErrors            *prometheus.CounterVec // op
	settingsMissing        prometheus.Counter
	settingsRejected       *prometheus.CounterVec // field

	// JoinAttempts is server_id, source ("known"|"unknown") and, on the
	// NetherNet router, entrance ("host"|"legacy"). Guard.Attempt counts the
	// host entrance; the NetherNet router counts legacy attempts here itself,
	// since those never reach the detector.
	JoinAttempts   *prometheus.CounterVec
	KnownGoodAdded *prometheus.CounterVec // server_id

	// ModeVerdicts is verdict ("offline"|"online"|"none"): the Java router's
	// mode verdicts from a backend's first login packet. Guard.ObserveMode counts
	// offline and online; the router counts none itself. mc-router only, nil on
	// the NetherNet router.
	ModeVerdicts *prometheus.CounterVec

	// BotChallenge is server_id and result ("kicked"|"passed"|"store_error"):
	// mc-router only, nil on the NetherNet router (readiness review S1).
	BotChallenge *prometheus.CounterVec

	// NetherNet router only; nil on mc-router.
	VerifyKeysLoaded    prometheus.Gauge
	VerifyUnavailable   prometheus.Counter
	VerifyShadowDropped prometheus.Counter
}

func NewMetrics(reg prometheus.Registerer, prefix string, nethernet bool) *Metrics {
	sid := []string{"server_id"}
	join := []string{"server_id", "source"}
	if nethernet {
		join = append(join, "entrance")
	}
	m := &Metrics{
		nethernet: nethernet,
		attackActive: prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: prefix, Name: "bot_attack_active",
			Help: "1 while the server is under a bot-join attack on this replica; store_down is the router state store's state, down at once and up after 3 answered seconds in a row."},
			[]string{"server_id", "store_down"}),
		attackStartedStoreDown: prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: prefix, Name: "bot_attack_started_store_down",
			Help: "1 when the current attack started while the router state store was down; fixed for the episode."}, sid),
		filtering: prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: prefix, Name: "bot_filtering",
			Help: "1 when joins to the server are challenged while it is under attack: its profile's mitigation is on and the customer has not paused it."}, sid),
		profile: prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: prefix, Name: "bot_profile",
			Help: "1 for the detection profile the server is on (javaOffline, javaOnline or bedrock); one series per server."},
			[]string{"server_id", "profile"}),
		attackSeconds: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: prefix, Name: "bot_attack_seconds_total",
			Help: "Seconds the server spent under a bot-join attack."}, sid),
		flaggedSeconds: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: prefix, Name: "bot_flagged_seconds_total",
			Help: "Seconds whose distinct unknown sources were flagged by the detector."}, sid),
		unknownSources: prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: prefix, Name: "join_unknown_sources_per_second",
			Help: "Distinct unknown sources that attempted to join the server, observed once a second.", Buckets: scoreBuckets}, sid),
		botScore: prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: prefix, Name: "bot_score",
			Help: "The larger of the fast and slow baselines' z-scores, observed once a second after warm-up.", Buckets: scoreBuckets}, sid),
		mitigationEnabled: prometheus.NewGauge(prometheus.GaugeOpts{Namespace: prefix, Name: "bot_mitigation_enabled",
			Help: "1 when this router's bot-join mitigation runtime setting is on."}),
		storeErrors: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: prefix, Name: "state_store_errors_total",
			Help: "Router state store calls that failed or timed out, by operation."}, []string{"op"}),
		settingsMissing: prometheus.NewCounter(prometheus.CounterOpts{Namespace: prefix, Name: "settings_missing_total",
			Help: "Settings polls that found no settings key while the store answered."}),
		settingsRejected: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: prefix, Name: "settings_rejected_total",
			Help: "Settings polls that read a field outside its bounds: connRateLimit or connRateLimitPerIp took its flag value, a profile field (<profile>.<field>) its spec default."}, []string{"field"}),
		JoinAttempts: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: prefix, Name: "join_attempts_total",
			Help: "Join attempts by known-good or unknown source."}, join),
		KnownGoodAdded: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: prefix, Name: "known_good_added_total",
			Help: "Sources this server's sessions added to the known-good set."}, sid),
	}
	cs := []prometheus.Collector{m.attackActive, m.attackStartedStoreDown, m.filtering, m.profile, m.attackSeconds, m.flaggedSeconds,
		m.unknownSources, m.botScore, m.mitigationEnabled, m.storeErrors, m.settingsMissing, m.settingsRejected, m.JoinAttempts, m.KnownGoodAdded}
	if !nethernet {
		m.BotChallenge = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: prefix, Name: "bot_challenge_total",
			Help: "Java join attempts challenged while the server was under attack, by result: kicked, passed (waited, or within the source's pass) or store_error (let through on a store error)."},
			[]string{"server_id", "result"})
		m.ModeVerdicts = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: prefix, Name: "mode_verdicts_total",
			Help: "Mode verdicts read from a backend's first login packet: offline, online, or none when it told neither."},
			[]string{"verdict"})
		cs = append(cs, m.BotChallenge, m.ModeVerdicts)
	}
	if nethernet {
		m.VerifyKeysLoaded = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: prefix, Name: "verify_keys_loaded",
			Help: "1 when the router holds Microsoft signing keys to verify Xbox identities."})
		m.VerifyUnavailable = prometheus.NewCounter(prometheus.CounterOpts{Namespace: prefix, Name: "verify_unavailable_total",
			Help: "Joins under attack let through unverified because no signing keys were loaded."})
		m.VerifyShadowDropped = prometheus.NewCounter(prometheus.CounterOpts{Namespace: prefix, Name: "verify_shadow_dropped_total",
			Help: "Shadow identity checks skipped because the pool was full."})
		cs = append(cs, m.VerifyKeysLoaded, m.VerifyUnavailable, m.VerifyShadowDropped)
	}
	reg.MustRegister(cs...)
	return m
}

// forget deletes every series that carries this server id.
func (m *Metrics) forget(serverID string) {
	l := prometheus.Labels{"server_id": serverID}
	m.attackActive.DeletePartialMatch(l)
	m.attackStartedStoreDown.DeletePartialMatch(l)
	m.filtering.DeletePartialMatch(l)
	m.profile.DeletePartialMatch(l)
	m.attackSeconds.DeletePartialMatch(l)
	m.flaggedSeconds.DeletePartialMatch(l)
	m.unknownSources.DeletePartialMatch(l)
	m.botScore.DeletePartialMatch(l)
	m.JoinAttempts.DeletePartialMatch(l)
	m.KnownGoodAdded.DeletePartialMatch(l)
	if m.BotChallenge != nil {
		m.BotChallenge.DeletePartialMatch(l)
	}
}
