package botguard

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sirupsen/logrus"
)

const (
	saveEvery          = 10 * time.Second
	pollEvery          = 30 * time.Second
	restoreAttackUnder = 60 * time.Second
	sharedAttackTTL    = 30 * time.Second // attack:<router>:<id>, rewritten every save while the local attack lasts
	storeUpAfter       = 3                // answered seconds in a row before the store_down label reads up again
	goneTTL            = 24 * time.Hour   // how long a forgotten server's tombstone is kept
)

// Settings are the runtime settings, JSON in the store key "settings"; the
// field names are the API's contract.
type Settings struct {
	JavaMitigation    bool    `json:"javaMitigation"`
	BedrockMitigation bool    `json:"bedrockMitigation"`
	K                 float64 `json:"k"`
	Floor             int     `json:"floor"`
	// The connection rate limits per second, global and per source IP; only
	// mc-router applies them.
	ConnRateLimit      int `json:"connRateLimit"`
	ConnRateLimitPerIP int `json:"connRateLimitPerIp"`
}

type Config struct {
	Router   string   // "mc-router" | "nethernet"; part of the state key
	Node     string   // node name, from the NODE_NAME env
	Defaults Settings // CLI defaults before the key is ever read
	Now      func() time.Time
}

// savedState is a server's detector as saved at state:<router>:<node>:<id>;
// times are unix ms, clear is the last admin-clear stamp applied.
type savedState struct {
	FM     float64 `json:"fm"`
	FV     float64 `json:"fv"`
	SM     float64 `json:"sm"`
	SV     float64 `json:"sv"`
	Attack bool    `json:"attack"`
	Since  int64   `json:"since"`
	Clear  int64   `json:"clear"`
	Saved  int64   `json:"saved"`
	// StartedDown is the episode's bot_attack_started_store_down flag.
	StartedDown bool `json:"startedDown"`
}

type server struct {
	det         *detector
	cur         map[string]struct{} // distinct unknown sources this second
	pending     bool                // saved state not read yet
	cleared     int64               // last admin-clear stamp applied
	downLabel   string              // store_down label of the live bot_attack_active series
	startedDown bool                // the current attack started while the store was down
	retry       bool                // the restore read failed: retry it each tick until the start warm-up ends
	shared      bool                // another node's attack:<router>:<id> is newer than the clear
}

// routedServer is the shared attack state of a routed server, kept apart from
// the detector so a server with no join on this replica still follows it.
type routedServer struct {
	since   int64 // another node's attack start last read (unix ms), 0 for none
	cleared int64 // last admin-clear stamp read with the shared key
}

// Guard runs the join-flood detector for every server routed by one router
// replica, and keeps its state and settings in step with the store.
type Guard struct {
	cfg Config
	st  *Store
	m   *Metrics

	mu       sync.Mutex
	servers  map[string]*server
	gone     map[string]time.Time     // forgotten ids, with when; Attempt ignores them until Track or goneTTL
	routed   map[string]*routedServer // ids with a route (Track until Forget)
	settings Settings
	down     bool // the store is down: the last second with calls had failures and no answer
	// labelDown is the store_down label: down at once with down, up again only
	// after storeUpAfter answered seconds in a row (upRun), so a partial
	// outage does not flip it every second (readiness review m7).
	labelDown bool
	upRun     int

	loaded     chan struct{} // closed once Run's first settings poll has returned
	loadedOnce sync.Once

	savesStopped atomic.Bool // SaveNow ran for a handover: Run's periodic saves stop

	onSettings func(Settings) // under mu
	notifyMu   sync.Mutex     // one onSettings call at a time, so polls that overlap deliver in order
}

// New panics when cfg.Node is empty: every replica would then share one state
// key per server and restore each other's attacks.
func New(cfg Config, st *Store, m *Metrics) *Guard {
	if cfg.Node == "" {
		panic("botguard: Config.Node is empty; set NODE_NAME")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	st.m = m
	g := &Guard{cfg: cfg, st: st, m: m, servers: map[string]*server{}, gone: map[string]time.Time{},
		routed: map[string]*routedServer{}, settings: cfg.Defaults, loaded: make(chan struct{})}
	g.setMitigationGauge(cfg.Defaults)
	return g
}

// SettingsLoaded is closed once Run's first settings poll has returned, read or not:
// a store outage must not hold a start (or a handover) back; the defaults apply.
func (g *Guard) SettingsLoaded() <-chan struct{} { return g.loaded }

// Run ticks the detector every second, saves its state every 10 s and polls
// settings and admin clears every 30 s, until ctx is done.
func (g *Guard) Run(ctx context.Context) {
	g.poll(ctx)
	g.loadedOnce.Do(func() { close(g.loaded) })
	tick, save, poll := time.NewTicker(time.Second), time.NewTicker(saveEvery), time.NewTicker(pollEvery)
	defer tick.Stop()
	defer save.Stop()
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			g.tick(ctx)
		case <-save.C:
			g.periodicSave(ctx)
		case <-poll.C:
			g.poll(ctx)
		}
	}
}

// Attempt counts one join attempt. source is the distinctness key for this
// second (Source's key when ok, else the raw address); known attempts are
// counted in join_attempts_total but skip the detector. An attempt for a
// forgotten server is ignored until Track.
func (g *Guard) Attempt(serverID, source string, known bool) {
	kind := "unknown"
	if known {
		kind = "known"
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, gone := g.gone[serverID]; gone {
		return // a connection that resolved the route just before it went
	}
	if g.m.nethernet {
		g.m.JoinAttempts.WithLabelValues(serverID, kind, "host").Inc()
	} else {
		g.m.JoinAttempts.WithLabelValues(serverID, kind).Inc()
	}
	sv := g.serverLocked(serverID)
	if !known {
		sv.cur[source] = struct{}{}
	}
}

// Track tells the guard a route for serverID exists, undoing an earlier
// Forget. The routers call it when a route appears.
func (g *Guard) Track(serverID string) {
	g.mu.Lock()
	delete(g.gone, serverID)
	if g.routed[serverID] == nil {
		g.routed[serverID] = &routedServer{}
	}
	g.mu.Unlock()
}

// UnderAttack is the local attack or the shared one (another replica's
// attack:<router>:<id>, read on the save cycle).
func (g *Guard) UnderAttack(serverID string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if sv, ok := g.servers[serverID]; ok && !sv.pending {
		return sv.det.attack || sv.shared
	}
	r := g.routed[serverID]
	return r != nil && r.since > r.cleared
}

// OnSettings sets fn and calls it once with the settings as they are now, then
// after each poll that changes them. Under notifyMu, so a poll that ends during
// the registration delivers after it, never before with an older value after.
func (g *Guard) OnSettings(fn func(Settings)) {
	g.notifyMu.Lock()
	defer g.notifyMu.Unlock()
	g.mu.Lock()
	g.onSettings = fn
	s := g.settings
	g.mu.Unlock()
	if fn != nil {
		fn(s)
	}
}

// notifySettings calls onSettings with the settings as they are now.
func (g *Guard) notifySettings() {
	g.notifyMu.Lock()
	defer g.notifyMu.Unlock()
	g.mu.Lock()
	fn, s := g.onSettings, g.settings
	g.mu.Unlock()
	if fn != nil {
		fn(s)
	}
}

func (g *Guard) Settings() Settings {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.settings
}

// Forget drops a server whose last route is gone: its detector state and every
// series that carries its id.
func (g *Guard) Forget(serverID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.servers, serverID)
	delete(g.routed, serverID)
	g.gone[serverID] = g.cfg.Now()
	g.m.forget(serverID)
}

// ForceAttackForTest puts a server under attack now, past warm-up and with no
// restore pending. Test-only: the routers' tests use it to exercise mitigation.
func (g *Guard) ForceAttackForTest(serverID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	sv := g.serverLocked(serverID)
	sv.pending = false
	sv.det.warm = 0
	sv.det.attack, sv.det.since, sv.det.quietRun = true, g.cfg.Now(), 0
}

func (g *Guard) serverLocked(id string) *server {
	sv, ok := g.servers[id]
	if !ok {
		sv = &server{det: newDetector(), cur: map[string]struct{}{}, pending: true}
		g.servers[id] = sv
		// present from the start, so increase() sees the first seconds
		g.m.attackSeconds.WithLabelValues(id)
		g.m.flaggedSeconds.WithLabelValues(id)
	}
	return sv
}

func (g *Guard) stateKey(id string) string {
	return "state:" + g.cfg.Router + ":" + g.cfg.Node + ":" + id
}

func (g *Guard) attackKey(id string) string {
	return "attack:" + g.cfg.Router + ":" + id
}

func (g *Guard) tick(ctx context.Context) {
	now := g.cfg.Now()
	g.restorePending(ctx, now)

	g.mu.Lock()
	defer g.mu.Unlock()
	k, floor := g.settings.K, g.settings.Floor
	if answered, failed := g.st.takeCalls(); failed > 0 && answered == 0 {
		g.down, g.labelDown, g.upRun = true, true, 0
	} else if answered > 0 {
		g.down = false
		if g.upRun++; g.upRun >= storeUpAfter {
			g.labelDown = false
		}
	}
	down := g.down
	for id, at := range g.gone {
		if now.Sub(at) > goneTTL {
			delete(g.gone, id)
		}
	}
	for id, sv := range g.servers {
		if sv.pending {
			continue // registered after this tick's restore; next tick
		}
		x := float64(len(sv.cur))
		if len(sv.cur) > 0 {
			sv.cur = map[string]struct{}{} // a fresh map frees a flood's buckets
		}
		warming, was := sv.det.warm > 0, sv.det.attack
		flagged, score := sv.det.step(x, k, floor, now)
		if sv.det.warm == 0 {
			sv.retry = false
		}
		if sv.det.attack && !was {
			sv.startedDown = down
		}
		g.m.unknownSources.WithLabelValues(id).Observe(x)
		if !warming {
			g.m.botScore.WithLabelValues(id).Observe(score)
		}
		if flagged {
			g.m.flaggedSeconds.WithLabelValues(id).Inc()
		}
		if sv.det.attack {
			g.m.attackSeconds.WithLabelValues(id).Inc()
		}
		g.setAttackGaugesLocked(id, sv, g.labelDown)
	}
}

func (g *Guard) setAttackGaugesLocked(id string, sv *server, down bool) {
	label := strconv.FormatBool(down)
	if sv.downLabel != "" && sv.downLabel != label {
		g.m.attackActive.DeleteLabelValues(id, sv.downLabel)
	}
	sv.downLabel = label
	g.m.attackActive.WithLabelValues(id, label).Set(b2f(sv.det.attack))
	g.m.attackStartedStoreDown.WithLabelValues(id).Set(b2f(sv.det.attack && sv.startedDown))
}

// restorePending reads the saved state and the clear stamp of every server
// seen for the first time. With nothing to restore it stays in warm-up.
func (g *Guard) restorePending(ctx context.Context, now time.Time) {
	g.mu.Lock()
	var ids []string
	for id, sv := range g.servers {
		if sv.pending || sv.retry {
			ids = append(ids, id)
		}
	}
	g.mu.Unlock()
	if len(ids) == 0 {
		return
	}
	keys := make([]string, 0, 2*len(ids))
	for _, id := range ids {
		keys = append(keys, g.stateKey(id))
	}
	for _, id := range ids {
		keys = append(keys, "clear:"+id)
	}
	vs, err := g.st.mget(ctx, "restore", keys)

	g.mu.Lock()
	defer g.mu.Unlock()
	for i, id := range ids {
		sv, ok := g.servers[id]
		if !ok || !(sv.pending || sv.retry) {
			continue
		}
		wasPending := sv.pending
		sv.pending = false
		if sv.retry = err != nil && sv.det.warm > 0; err == nil {
			if raw, ok := vs[i].(string); ok {
				restoreLocked(sv, raw, now)
			}
			applyClearLocked(sv, vs[len(ids)+i])
		}
		// the entry is ready now: carry over the shared attack read while it was
		// routed only. Only on this step: once ready, save keeps sv.shared fresh
		// and r.since is no longer read, so a retry must not put it back.
		if r := g.routed[id]; r != nil && wasPending {
			sv.shared = r.since > max(sv.cleared, r.cleared)
		}
	}
}

func restoreLocked(sv *server, raw string, now time.Time) {
	var s savedState
	if json.Unmarshal([]byte(raw), &s) != nil {
		return
	}
	d := sv.det
	d.fast, d.slow, d.warm = ewma{s.FM, s.FV}, ewma{s.SM, s.SV}, 0
	sv.cleared = s.Clear
	d.since = time.UnixMilli(s.Since)
	if s.Attack && now.UnixMilli()-s.Saved < restoreAttackUnder.Milliseconds() {
		d.attack, sv.startedDown = true, s.StartedDown
	}
}

// applyClearLocked applies an admin-clear stamp (unix ms) newer than the last
// one this server applied.
func applyClearLocked(sv *server, v any) {
	raw, ok := v.(string)
	if !ok {
		return
	}
	stamp, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || stamp <= sv.cleared {
		return
	}
	sv.cleared = stamp
	sv.det.clear()
	sv.shared = false
}

// save writes each server's state and, for a local attack, the shared
// attack key; then it reads the shared attack key of every server it has a
// detector for or a route to, with the clear stamp of those it has no
// detector for, in one MGET. It returns the error of a failed write.
func (g *Guard) save(ctx context.Context) error {
	now := g.cfg.Now().UnixMilli()
	kv, attacks := map[string][]byte{}, map[string][]byte{}
	var ids []string
	g.mu.Lock()
	for id, sv := range g.servers {
		d := sv.det
		if sv.pending {
			continue
		}
		ids = append(ids, id)
		if d.attack {
			attacks[g.attackKey(id)] = []byte(strconv.FormatInt(d.since.UnixMilli(), 10) + ":" + g.cfg.Node)
		}
		if d.warm > 0 {
			continue // no baselines yet: a restore must start warm-up again
		}
		b, _ := json.Marshal(savedState{FM: d.fast.mean, FV: d.fast.v, SM: d.slow.mean, SV: d.slow.v,
			Attack: d.attack, Since: d.since.UnixMilli(), Clear: sv.cleared, Saved: now,
			StartedDown: d.attack && sv.startedDown})
		kv[g.stateKey(id)] = b
	}
	g.mu.Unlock()
	var werr error
	if len(kv) > 0 {
		werr = g.st.setAll(ctx, "save", kv, stateTTL)
	}
	if len(attacks) > 0 {
		werr = errors.Join(werr, g.st.setAll(ctx, "shared_attack_write", attacks, sharedAttackTTL))
	}
	g.mu.Lock()
	var routedOnly []string // routed ids with no ready detector entry
	for id := range g.routed {
		if sv, ok := g.servers[id]; !ok || sv.pending {
			routedOnly = append(routedOnly, id)
		}
	}
	g.mu.Unlock()
	if len(ids)+len(routedOnly) == 0 {
		return werr
	}
	keys := make([]string, 0, len(ids)+2*len(routedOnly))
	for _, id := range ids {
		keys = append(keys, g.attackKey(id))
	}
	for _, id := range routedOnly {
		keys = append(keys, g.attackKey(id), "clear:"+id)
	}
	vs, err := g.st.mget(ctx, "shared_attack_read", keys)
	at := func(i int) any { // a store error reads as every key missing: not under attack
		if err != nil {
			return nil
		}
		return vs[i]
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, id := range ids {
		// a pending entry may be a new one made during the MGET: its restore decides
		if sv, ok := g.servers[id]; ok && !sv.pending {
			cleared := sv.cleared
			if r := g.routed[id]; r != nil {
				cleared = max(cleared, r.cleared)
			}
			sv.shared = g.otherStart(at(i)) > cleared
		}
	}
	for i, id := range routedOnly {
		r := g.routed[id]
		if r == nil {
			continue
		}
		j := len(ids) + 2*i
		if stamp, ok := parseMs(at(j + 1)); ok && stamp > r.cleared {
			r.cleared = stamp
		}
		r.since = g.otherStart(at(j))
	}
	return werr
}

// SaveNow runs the save cycle at once and returns a failed write. A handover calls
// it before it gives its listeners away, so the next process restores this state.
// It also stops the periodic saves: the old process's detector decays through the
// handover's tail and must not overwrite the state the next process restored.
func (g *Guard) SaveNow(ctx context.Context) error {
	g.savesStopped.Store(true)
	return g.save(ctx)
}

// ResumeSaves undoes SaveNow's stop, for a handover that aborted.
func (g *Guard) ResumeSaves() { g.savesStopped.Store(false) }

// periodicSave is Run's 10 s save, skipped after SaveNow until ResumeSaves.
func (g *Guard) periodicSave(ctx context.Context) {
	if !g.savesStopped.Load() {
		g.save(ctx)
	}
}

// Reload is for a process taking over in a handover, before it accepts: it reads the
// settings key again, restores every routed server this node saved state for (the
// state the old process saved with SaveNow), and reads the shared attacks. A server
// with nothing saved keeps the lazy restore on its first join.
func (g *Guard) Reload(ctx context.Context) error {
	if err := g.poll(ctx); err != nil {
		return err
	}
	g.mu.Lock()
	var ids []string
	for id := range g.routed {
		if _, ok := g.servers[id]; !ok {
			ids = append(ids, id)
		}
	}
	g.mu.Unlock()
	if len(ids) > 0 {
		keys := make([]string, len(ids))
		for i, id := range ids {
			keys[i] = g.stateKey(id)
		}
		vs, err := g.st.mget(ctx, "restore", keys)
		if err != nil {
			return err
		}
		g.mu.Lock()
		for i, id := range ids {
			if _, saved := vs[i].(string); saved && g.routed[id] != nil {
				g.serverLocked(id)
			}
		}
		g.mu.Unlock()
	}
	g.restorePending(ctx, g.cfg.Now())
	return g.save(ctx)
}

// otherStart reads an attack:<router>:<id> value, "<since>:<node>", and returns
// the start when another node wrote it; 0 for its own node's value (it must
// not outlive the local attack, also across a restart), a missing key or an
// unreadable value.
func (g *Guard) otherStart(v any) int64 {
	raw, ok := v.(string)
	if !ok {
		return 0
	}
	ms, node, ok := strings.Cut(raw, ":")
	if !ok || node == g.cfg.Node {
		return 0
	}
	since, ok := parseMs(ms)
	if !ok {
		return 0
	}
	return since
}

func parseMs(v any) (int64, bool) {
	raw, ok := v.(string)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	return n, err == nil
}

// SaveForTest runs the 10 s save cycle now, after the restore read of any
// server seen for the first time. Test-only: the routers' tests use it to
// read another replica's shared attack key.
func (g *Guard) SaveForTest(ctx context.Context) {
	g.restorePending(ctx, g.cfg.Now())
	g.save(ctx)
}

// poll reads the settings key and the admin-clear stamps of known servers.
// A store error keeps the last settings read. A missing key keeps them too,
// except the rate limits, which take the flag values as a process started then
// would. It returns the error of the settings read.
func (g *Guard) poll(ctx context.Context) error {
	b, found, err := g.st.get(ctx, "settings", "settings")
	readErr := err
	g.mu.Lock()
	before := g.settings
	switch {
	case err != nil:
	case !found:
		g.m.settingsMissing.Inc()
		g.settings.ConnRateLimit, g.settings.ConnRateLimitPerIP = g.cfg.Defaults.ConnRateLimit, g.cfg.Defaults.ConnRateLimitPerIP
	default:
		s, rejected, err := decodeSettings(b, g.settings, g.cfg.Defaults)
		if err != nil {
			g.m.settingsMissing.Inc()
			logrus.WithError(err).Warn("botguard: unreadable settings key; keeping the last settings")
		} else {
			g.settings = s
		}
		for _, field := range rejected {
			g.m.settingsRejected.WithLabelValues(field).Inc()
		}
	}
	changed := g.settings != before
	g.setMitigationGauge(g.settings)
	var ids []string
	for id, sv := range g.servers {
		if !sv.pending {
			ids = append(ids, id)
		}
	}
	g.mu.Unlock()
	if changed {
		g.notifySettings()
	}
	if len(ids) == 0 {
		return readErr
	}

	keys := make([]string, len(ids))
	for i, id := range ids {
		keys[i] = "clear:" + id
	}
	vs, err := g.st.mget(ctx, "clear", keys)
	if err != nil {
		return readErr
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, id := range ids {
		if sv, ok := g.servers[id]; ok {
			applyClearLocked(sv, vs[i])
		}
	}
	return readErr
}

func (g *Guard) setMitigationGauge(s Settings) {
	on := s.JavaMitigation
	if g.m.nethernet {
		on = s.BedrockMitigation
	}
	g.m.mitigationEnabled.Set(b2f(on))
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// decodeSettings reads the settings key over last, so a mitigation switch, k or
// floor the key lacks keeps its last value. A rate limit the key lacks takes its
// value from defaults, the startup flags, so a process started after the field
// went away agrees with the running one. The numbers are JSON numbers; the
// integer ones are truncated. A k or floor outside the API's bounds (k 2-20,
// floor 1-100), or a rate limit outside the owner's (global 50-100000, per IP
// 2-1000 per second), takes its value from defaults. rejected names the rate
// limit fields out of bounds, for the settings_rejected_total metric.
func decodeSettings(b []byte, last, defaults Settings) (s Settings, rejected []string, err error) {
	var raw struct {
		JavaMitigation     *bool    `json:"javaMitigation"`
		BedrockMitigation  *bool    `json:"bedrockMitigation"`
		K                  *float64 `json:"k"`
		Floor              *float64 `json:"floor"`
		ConnRateLimit      *float64 `json:"connRateLimit"`
		ConnRateLimitPerIP *float64 `json:"connRateLimitPerIp"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return last, nil, err
	}
	s = last
	if raw.JavaMitigation != nil {
		s.JavaMitigation = *raw.JavaMitigation
	}
	if raw.BedrockMitigation != nil {
		s.BedrockMitigation = *raw.BedrockMitigation
	}
	if raw.K != nil {
		s.K = defaults.K
		if within(*raw.K, 2, 20) {
			s.K = *raw.K
		}
	}
	if raw.Floor != nil {
		s.Floor = defaults.Floor
		if within(*raw.Floor, 1, 100) {
			s.Floor = int(*raw.Floor)
		}
	}
	rateField := func(v *float64, lo, hi float64, field string, dst *int, flag int) {
		*dst = flag
		if v == nil {
			return
		}
		if within(*v, lo, hi) {
			*dst = int(*v)
		} else {
			rejected = append(rejected, field)
		}
	}
	rateField(raw.ConnRateLimit, 50, 100000, "connRateLimit", &s.ConnRateLimit, defaults.ConnRateLimit)
	rateField(raw.ConnRateLimitPerIP, 2, 1000, "connRateLimitPerIp", &s.ConnRateLimitPerIP, defaults.ConnRateLimitPerIP)
	return s, rejected, nil
}

// within reports whether lo <= v <= hi; NaN never is.
func within(v, lo, hi float64) bool { return v >= lo && v <= hi }
