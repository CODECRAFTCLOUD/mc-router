package nethernet

import (
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
)

// Metrics are the router's own series. They register on the registerer given to
// NewMetrics, never on the default registry the Java mc-router metrics use.
// A nil *Metrics is valid and records nothing.
type Metrics struct {
	SignalingRequests *prometheus.CounterVec // transport (tls, http; "" when refused before a byte is read), result
	TLSHandshakes     *prometheus.CounterVec // outcome
	WakeHolds         *prometheus.CounterVec // outcome
	Sessions          *prometheus.GaugeVec   // server, state (signaled, bound), lobby (true, false)
	UDPDropped        *prometheus.CounterVec // reason
	RegistryErrors    prometheus.Counter
	RegistryQueueFull prometheus.Counter
	LookupsDropped    *prometheus.CounterVec // kind (s, c)
	AnswerRetries     *prometheus.CounterVec // outcome (recovered, exhausted)
	VerifyShadow      *prometheus.CounterVec // result (ok, refused, unavailable), bound
	IdentityRefusals  *prometheus.CounterVec // reason (refusal* in identity.go)
	AsleepCards       *prometheus.CounterVec // source (query, remembered, none)
	CardProtocols     *prometheus.CounterVec // above_geyser (true, false, unknown)
}

func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		SignalingRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "nethernet_signaling_requests_total", Help: "NetherNet signaling requests by transport (tls, http) and result.",
		}, []string{"transport", "result"}),
		TLSHandshakes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "nethernet_tls_handshakes_total", Help: "TLS handshakes on the signaling port by outcome.",
		}, []string{"outcome"}),
		WakeHolds: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "nethernet_wake_holds_total", Help: "Signaling requests held for a wake, by outcome.",
		}, []string{"outcome"}),
		Sessions: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "nethernet_sessions", Help: "Relay sessions by server, state (signaled, bound) and whether they go to the waiting lobby (lobby true, counted under the server the player waits for).",
		}, []string{"server", "state", "lobby"}),
		UDPDropped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "nethernet_udp_dropped_total", Help: "UDP datagrams the relay dropped, by reason.",
		}, []string{"reason"}),
		RegistryErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "nethernet_registry_errors_total", Help: "Errors from the shared session registry.",
		}),
		RegistryQueueFull: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "nethernet_registry_queue_full_total",
			Help: "Shared-registry writes skipped because the worker queue was full; the datagram is still forwarded.",
		}),
		LookupsDropped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "nethernet_registry_lookups_dropped_total",
			Help: "Shared-registry lookups skipped because their budget or queue was full, by kind (s: session by STUN username, c: client by address); the client's retransmit retries.",
		}, []string{"kind"}),
		AnswerRetries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "nethernet_answer_retries_total",
			Help: "Joins whose answer had no candidate at the pod address and whose offer was forwarded again, by how the re-forwards ended: an answer that named the pod and a registered session (recovered), or a 502 (exhausted).",
		}, []string{"outcome"}),
		VerifyShadow: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "nethernet_verify_shadow_total",
			Help: "Stage-1 shadow identity checks of joins to awake servers, counted once when their session ends, by result (ok, refused, unavailable: no signing keys) and whether the session had bound.",
		}, []string{"result", "bound"}),
		IdentityRefusals: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "nethernet_identity_refusals_total",
			Help: "Joins refused by the identity check (a wake, or a join under a bot attack), by reason: missing, malformed, no_keys, token_alg, token_sig, claims, cpk, fp_alg, fp_sig.",
		}, []string{"reason"}),
		AsleepCards: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "nethernet_asleep_cards_total",
			Help: "Asleep cards the router answered itself, by where protocol and version came from: query (the client's own), remembered (this server's last BDS card on this pod), none (both left out).",
		}, []string{"source"}),
		CardProtocols: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "nethernet_card_protocol_requests_total",
			Help: "Server-list GETs with a valid ?protocol=, by whether it is above the newest protocol the lobby's Geyser supports (unknown while settings carry none), for the Geyser update alert.",
		}, []string{"above_geyser"}),
	}
	reg.MustRegister(m.CardProtocols, m.SignalingRequests, m.TLSHandshakes, m.WakeHolds, m.Sessions, m.UDPDropped, m.RegistryErrors, m.RegistryQueueFull, m.LookupsDropped, m.AnswerRetries, m.VerifyShadow, m.IdentityRefusals, m.AsleepCards)
	return m
}

func (m *Metrics) dropped(reason string) {
	if m != nil {
		m.UDPDropped.WithLabelValues(reason).Inc()
	}
}

func (m *Metrics) registryError() {
	if m != nil {
		m.RegistryErrors.Inc()
	}
}

func (m *Metrics) session(server, state string, lobby bool, delta float64) {
	if m != nil {
		m.Sessions.WithLabelValues(server, state, strconv.FormatBool(lobby)).Add(delta)
	}
}

func (m *Metrics) queueFull() {
	if m != nil {
		m.RegistryQueueFull.Inc()
	}
}

func (m *Metrics) lookupDropped(kind string) {
	if m != nil {
		m.LookupsDropped.WithLabelValues(kind).Inc()
	}
}

func (m *Metrics) signal(transport, result string) {
	if m != nil {
		m.SignalingRequests.WithLabelValues(transport, result).Inc()
	}
}

func (m *Metrics) tlsHandshake(outcome string) {
	if m != nil {
		m.TLSHandshakes.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) wakeHold(outcome string) {
	if m != nil {
		m.WakeHolds.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) verifyShadow(result string, bound bool) {
	if m != nil {
		m.VerifyShadow.WithLabelValues(result, strconv.FormatBool(bound)).Inc()
	}
}

func (m *Metrics) identityRefused(reason string) {
	if m != nil {
		m.IdentityRefusals.WithLabelValues(reason).Inc()
	}
}

func (m *Metrics) answerRetry(outcome string) {
	if m != nil {
		m.AnswerRetries.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) asleepCard(source string) {
	if m != nil {
		m.AsleepCards.WithLabelValues(source).Inc()
	}
}

func (m *Metrics) cardProtocol(above string) {
	if m != nil {
		m.CardProtocols.WithLabelValues(above).Inc()
	}
}
