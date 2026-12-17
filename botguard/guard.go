package botguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
	modeWriteEvery     = time.Hour        // at most one successful mode:<id> write per server and verdict an hour
	minuteCap          = 10_000           // minute window entries per server; above every MinuteFloor (≤ 1000)
)

// Mode is a Java server's login mode, as the Java router learns it from a
// backend's first login packet.
type Mode uint8

const (
	ModeUnknown Mode = iota
	ModeOffline
	ModeOnline
)

// String is the mode's store value and verdict label.
func (m Mode) String() string {
	switch m {
	case ModeOffline:
		return "offline"
	case ModeOnline:
		return "online"
	}
	return "none"
}

type modeEntry struct {
	val   Mode
	wrote [3]time.Time // the last mode:<id> write per verdict, for the hourly throttle
	// unconfirmed: an offline verdict since which no write succeeded, no poll
	// read offline and no online verdict arrived; a poll that reads online
	// leaves it as it is, a later local online verdict ends it.
	unconfirmed bool
	confirmed   uint64 // Guard.modeSeq when the last offline write succeeded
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
	// The per-minute baselines, present when M; a state saved before they
	// existed (or during their warm-up) restores with their warm-up.
	MFM float64 `json:"mfm"`
	MFV float64 `json:"mfv"`
	MSM float64 `json:"msm"`
	MSV float64 `json:"msv"`
	M   bool    `json:"m"`
}

type server struct {
	det         *detector
	cur         map[string]struct{} // distinct unknown sources this second
	minute      map[string]int64    // distinct unknown sources of the last 60 s, with the unix second last seen
	pending     bool                // saved state not read yet
	cleared     int64               // last admin-clear stamp applied
	downLabel   string              // store_down label of the live bot_attack_active series
	profile     ProfileName         // profile label of the live bot_profile series
	startedDown bool                // the current attack started while the store was down
	retry       bool                // the restore read failed: retry it each tick until the start warm-up ends
	shared      bool                // another node's attack:<router>:<id> is newer than the clear
	attackSeen  time.Time           // the last time this replica saw an attack here or shared (zero: none)
	seenHere    time.Time           // the last time this replica's own detector saw an attack (zero: none)
	seenWrote   time.Time           // seenHere as of the last successful atkseen:<router>:<id> write
}

// sawLocalAttack stamps an attack of this replica's own detector seen at now.
func (sv *server) sawLocalAttack(now time.Time) { sv.attackSeen, sv.seenHere = now, now }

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

	mu      sync.Mutex
	servers map[string]*server
	gone    map[string]time.Time     // forgotten ids, with when; Attempt ignores them until Track or goneTTL
	routed  map[string]*routedServer // ids with a route (Track until Forget)
	// modes and pauseUntil (unix ms) are the Java router's per-server mode and
	// customer pause; the NetherNet router leaves them empty.
	modes      map[string]*modeEntry
	pauseUntil map[string]int64
	modeSeq    uint64 // counts confirmed offline writes, so a poll can tell a read older than one
	settings   Settings
	down       bool // the store is down: the last second with calls had failures and no answer
	// labelDown is the store_down label: down at once with down, up again only
	// after storeUpAfter answered seconds in a row (upRun), so a partial
	// outage does not flip it every second (readiness review m7).
	labelDown bool
	upRun     int

	loaded     chan struct{} // closed once Run's first settings poll has returned
	loadedOnce sync.Once

	savesStopped atomic.Bool // SaveNow ran for a handover: Run's periodic saves stop

	onSettings []func(Settings) // under mu
	notifyMu   sync.Mutex       // one onSettings call at a time, so polls that overlap deliver in order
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
		routed: map[string]*routedServer{}, modes: map[string]*modeEntry{}, pauseUntil: map[string]int64{},
		settings: cfg.Defaults, loaded: make(chan struct{})}
	g.setMitigationGauge(cfg.Defaults)
	return g
}

// SettingsLoaded is closed once Run's first settings poll has returned, read or not:
// a store outage must not hold a start (or a handover) back; the defaults apply.
func (g *Guard) SettingsLoaded() <-chan struct{} { return g.loaded }

// Lobby returns the lobby switches and limits from the last settings read.
func (g *Guard) Lobby() LobbySettings {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.settings.Lobby
}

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
	if known {
		return
	}
	now := g.cfg.Now()
	if _, in := sv.minute[source]; in || len(sv.minute) < minuteCap {
		sv.minute[source] = now.Unix()
	}
	if _, seen := sv.cur[source]; seen {
		return // a source new to minute this second is new to cur too
	}
	sv.cur[source] = struct{}{}
	if sv.pending {
		return
	}
	// the start inside the second: tick never sees it begin, so the episode's
	// flag and gauges are set here; the 10 s save carries it to the store.
	if sv.det.trigger(float64(len(sv.cur)), float64(len(sv.minute)), g.settings.Profile(g.profileLocked(serverID)), now) {
		// down as the tick will judge this second: an answered call means up, a
		// failed one down; with no call yet, the last second's verdict
		answered, failed := g.st.callsSoFar()
		sv.startedDown = answered == 0 && (failed > 0 || g.down)
		g.setAttackGaugesLocked(serverID, sv, g.labelDown)
	}
}

// ObserveMode takes a mode verdict from a backend's first login packet. Java
// router only: a no-op on the NetherNet router, and for ModeUnknown, whose
// "none" the router counts itself. An offline verdict sets the server's mode
// in memory at once; an online one reaches memory only from the store, on the
// next poll, so a router start never weakens a server before it has read the
// store. A later online verdict ends the hold of an offline one whose write
// never succeeded, so the store's online applies again. The store write runs
// in the background and never blocks: at most once an hour per server and
// verdict once a write succeeds; a failed write frees the slot.
func (g *Guard) ObserveMode(serverID string, m Mode) {
	if g.m.nethernet || m == ModeUnknown {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, gone := g.gone[serverID]; gone {
		return
	}
	g.m.ModeVerdicts.WithLabelValues(m.String()).Inc()
	e := g.modeLocked(serverID)
	if m == ModeOffline {
		e.val, e.unconfirmed = ModeOffline, true // throttled or not: the newest verdict is offline
	} else {
		e.unconfirmed = false // memory stays as it is: online reaches it only from a poll
	}
	now := g.cfg.Now()
	if !e.wrote[m].IsZero() && now.Sub(e.wrote[m]) < modeWriteEvery {
		return
	}
	e.wrote[m] = now
	g.st.writes.Add(1)
	go func() {
		defer g.st.writes.Done()
		err := g.st.writeMode(context.Background(), serverID, m)
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.modes[serverID] != e {
			return // forgotten, or reset by a poll that found the key missing
		}
		switch {
		case err != nil:
			if e.wrote[m].Equal(now) {
				e.wrote[m] = time.Time{} // the next verdict writes again
			}
		case m == ModeOffline:
			g.modeSeq++
			e.unconfirmed, e.confirmed = false, g.modeSeq
		}
	}()
}

func (g *Guard) modeLocked(id string) *modeEntry {
	e := g.modes[id]
	if e == nil {
		e = &modeEntry{}
		g.modes[id] = e
	}
	return e
}

// ProfileOf is the profile the server is detected and filtered with: bedrock on
// the NetherNet router; on the Java router javaOnline when the server's mode is
// online, else javaOffline (offline, not known yet, or the store down with
// nothing in memory).
func (g *Guard) ProfileOf(serverID string) ProfileName {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.profileLocked(serverID)
}

func (g *Guard) profileLocked(id string) ProfileName {
	if g.m.nethernet {
		return Bedrock
	}
	if e := g.modes[id]; e != nil && e.val == ModeOnline {
		return JavaOnline
	}
	return JavaOffline
}

// Filtering reports whether the server's joins are challenged while it is under
// attack: its profile's mitigation, unless the profile is javaOffline and the
// customer paused protection. A pause never touches another profile.
func (g *Guard) Filtering(serverID string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.filteringLocked(serverID)
}

func (g *Guard) filteringLocked(id string) bool {
	n := g.profileLocked(id)
	paused := n == JavaOffline && g.pauseUntil[id] > g.cfg.Now().UnixMilli()
	return g.settings.Profile(n).Mitigation && !paused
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

// AttackDuring reports whether serverID was under attack at any time since
// began: now, or when this replica last saw one, or by an attack that started
// since (the restored start, for a session handed over across a router
// upgrade), or as recorded in the store by any replica of either router, this
// process before a handover included: kg: is shared by both routers, and a
// crossplay server routes on both under one id. A session that overlaps an attack never
// mints known-good: a bot that joined before the detector fired must not leave
// with a pass (DEVIATIONS #1961). It reads the store, so it runs off the join
// path; a store error answers true (a pass is a bonus, a wrong pass the bug).
func (g *Guard) AttackDuring(ctx context.Context, serverID string, began time.Time) bool {
	if g.UnderAttack(serverID) || g.attackSeenSince(serverID, began) {
		return true
	}
	keys := make([]string, len(attackRecordRouters))
	for i, r := range attackRecordRouters {
		keys[i] = "atkseen:" + r + ":" + serverID
	}
	ms, err := g.st.attackSeen(ctx, keys)
	return err != nil || ms >= began.UnixMilli()
}

func (g *Guard) attackSeenSince(serverID string, began time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	sv, ok := g.servers[serverID]
	if !ok {
		return false
	}
	return !sv.attackSeen.IsZero() && !sv.attackSeen.Before(began) ||
		!sv.det.since.IsZero() && !sv.det.since.Before(began)
}

// OnSettings adds fn to the subscribers and calls it once with the settings as
// they are now; every subscriber is called after each poll that changes them.
// Under notifyMu, so a poll that ends during the registration delivers after
// it, never before with an older value after. A nil fn is ignored.
func (g *Guard) OnSettings(fn func(Settings)) {
	if fn == nil {
		return
	}
	g.notifyMu.Lock()
	defer g.notifyMu.Unlock()
	g.mu.Lock()
	g.onSettings = append(g.onSettings, fn)
	s := g.settings
	g.mu.Unlock()
	fn(s)
}

// notifySettings calls every subscriber with the settings as they are now.
func (g *Guard) notifySettings() {
	g.notifyMu.Lock()
	defer g.notifyMu.Unlock()
	g.mu.Lock()
	fns, s := slices.Clone(g.onSettings), g.settings
	g.mu.Unlock()
	for _, fn := range fns {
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
	delete(g.modes, serverID)
	delete(g.pauseUntil, serverID)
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
	sv.det.warm, sv.det.minute.warm = 0, 0
	sv.det.attack, sv.det.since, sv.det.quietRun = true, g.cfg.Now(), 0
}

func (g *Guard) serverLocked(id string) *server {
	sv, ok := g.servers[id]
	if !ok {
		sv = &server{det: newDetector(), cur: map[string]struct{}{}, minute: map[string]int64{}, pending: true}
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

// attackRecordRouters are the Config.Router values whose attack records a mint reads.
var attackRecordRouters = [...]string{"mc-router", "nethernet"}

func (g *Guard) attackSeenKey(id string) string {
	return "atkseen:" + g.cfg.Router + ":" + id
}

func (g *Guard) tick(ctx context.Context) {
	now := g.cfg.Now()
	g.restorePending(ctx, now)

	g.mu.Lock()
	defer g.mu.Unlock()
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
		x, x60 := float64(len(sv.cur)), float64(len(sv.minute))
		if len(sv.cur) > 0 {
			sv.cur = map[string]struct{}{} // a fresh map frees a flood's buckets
		}
		warming, was := sv.det.warm > 0, sv.det.attack
		flagged, score := sv.det.step(x, x60, g.settings.Profile(g.profileLocked(id)), now)
		pruneMinute(sv, now)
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
		if sv.det.attack || was { // was: an attack that ended in this second was on until now
			sv.sawLocalAttack(now)
		} else if sv.shared {
			sv.attackSeen = now
		}
		g.setAttackGaugesLocked(id, sv, g.labelDown)
	}
}

// pruneMinute drops the sources last seen 60 s or more before now, so after
// the tick the window holds the 59 seconds before and the one starting.
func pruneMinute(sv *server, now time.Time) {
	n, cut := len(sv.minute), now.Unix()-60
	for src, at := range sv.minute {
		if at <= cut {
			delete(sv.minute, src)
		}
	}
	if n > 0 && len(sv.minute) == 0 {
		sv.minute = map[string]int64{} // a fresh map frees a flood's buckets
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
	n := g.profileLocked(id)
	if sv.profile != "" && sv.profile != n {
		g.m.profile.DeleteLabelValues(id, string(sv.profile))
	}
	sv.profile = n
	g.m.profile.WithLabelValues(id, string(n)).Set(1)
	g.m.filtering.WithLabelValues(id).Set(b2f(g.filteringLocked(id)))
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
			applyClearLocked(sv, vs[len(ids)+i], now)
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
	if s.M {
		d.minute = baselines{fast: ewma{s.MFM, s.MFV}, slow: ewma{s.MSM, s.MSV}}
	}
	sv.cleared = s.Clear
	d.since = time.UnixMilli(s.Since)
	if s.Attack && now.UnixMilli()-s.Saved < restoreAttackUnder.Milliseconds() {
		d.attack, sv.startedDown = true, s.StartedDown
	}
}

// applyClearLocked applies an admin-clear stamp (unix ms) newer than the last
// one this server applied. An attack it ends was on until now.
func applyClearLocked(sv *server, v any, now time.Time) {
	raw, ok := v.(string)
	if !ok {
		return
	}
	stamp, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || stamp <= sv.cleared {
		return
	}
	sv.cleared = stamp
	if sv.det.attack {
		sv.sawLocalAttack(now)
	}
	sv.det.clear()
	sv.shared = false
}

// save writes each server's state and, for a local attack, the shared attack
// key and the save's time at atkseen:<router>:<id> (once more after the attack
// ended, so any replica and any later process can tell a past attack from a
// session's start: DEVIATIONS #1961); then it reads the shared attack key of
// every server it has a detector for or a route to, with the clear stamp of
// those it has no detector for, in one MGET. It returns the error of a failed
// write.
func (g *Guard) save(ctx context.Context) error {
	now := g.cfg.Now().UnixMilli()
	kv, attacks, seen := map[string][]byte{}, map[string][]byte{}, map[string][]byte{}
	seenAt := map[string]time.Time{} // the seenHere each atkseen write carries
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
		if d.attack || sv.seenHere.After(sv.seenWrote) {
			seen[g.attackSeenKey(id)] = []byte(strconv.FormatInt(now, 10))
			seenAt[id] = sv.seenHere
		}
		if d.warm > 0 {
			continue // no baselines yet: a restore must start warm-up again
		}
		b, _ := json.Marshal(savedState{FM: d.fast.mean, FV: d.fast.v, SM: d.slow.mean, SV: d.slow.v,
			Attack: d.attack, Since: d.since.UnixMilli(), Clear: sv.cleared, Saved: now,
			StartedDown: d.attack && sv.startedDown,
			MFM:         d.minute.fast.mean, MFV: d.minute.fast.v, MSM: d.minute.slow.mean, MSV: d.minute.slow.v, M: d.minute.warm == 0})
		kv[g.stateKey(id)] = b
	}
	g.mu.Unlock()
	var werr error
	if len(kv) > 0 {
		if err := g.st.setAll(ctx, "save", kv, stateTTL); err != nil {
			werr = fmt.Errorf("the state write: %w", err)
		}
	}
	if len(attacks) > 0 {
		if err := g.st.setAll(ctx, "shared_attack_write", attacks, sharedAttackTTL); err != nil {
			werr = errors.Join(werr, fmt.Errorf("the shared attack write: %w", err))
		}
	}
	var serr error
	if len(seen) > 0 {
		if serr = g.st.setAll(ctx, "attack_seen_write", seen, attackSeenTTL); serr != nil {
			werr = errors.Join(werr, fmt.Errorf("the attack record write: %w", serr))
		}
	}
	g.mu.Lock()
	for id, at := range seenAt {
		if sv, ok := g.servers[id]; ok && serr == nil { // a failed write is retried at the next save
			sv.seenWrote = at
		}
	}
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
		return fmt.Errorf("the settings read: %w", err)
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
			return fmt.Errorf("the state read: %w", err)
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
	if err := g.save(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrRestoredButNotSaved, err)
	}
	return nil
}

// ErrRestoredButNotSaved marks a Reload error from its closing save: the state
// was restored, only the save after it failed.
var ErrRestoredButNotSaved = errors.New("the state was restored; the save after it failed")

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
// would, and the lobbies, which go off (as they do on an unreadable key). It
// returns the error of the settings read.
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
		g.settings.Lobby = LobbySettings{} // the lobbies follow the API: no key, no lobby
	default:
		s, rejected, err := decodeSettings(b, g.settings, g.cfg.Defaults)
		if err != nil {
			g.m.settingsMissing.Inc()
			g.settings.Lobby = LobbySettings{} // an unreadable key turns every lobby off
			logrus.WithError(err).Warn("botguard: unreadable settings key; keeping the last settings, every lobby off")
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
	if !g.m.nethernet {
		g.readProfiles(ctx)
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
	now := g.cfg.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, id := range ids {
		if sv, ok := g.servers[id]; ok {
			applyClearLocked(sv, vs[i], now)
		}
	}
	return readErr
}

// readProfiles reads mode:<id> and pause:<id> of every server routed or seen,
// in one MGET. A store error keeps the modes in memory and drops every pause:
// a pause that cannot be read leaves the server protected. A missing or other
// mode value is unknown, and the write throttle starts over. An online value
// never undoes a local offline verdict the store has not confirmed, unless a
// later local online verdict ended that hold, nor one confirmed after this
// read began.
func (g *Guard) readProfiles(ctx context.Context) {
	g.mu.Lock()
	seq := g.modeSeq
	ids := make([]string, 0, len(g.routed)+len(g.servers))
	for id := range g.routed {
		ids = append(ids, id)
	}
	for id := range g.servers {
		if g.routed[id] == nil {
			ids = append(ids, id)
		}
	}
	g.mu.Unlock()
	if len(ids) == 0 {
		return
	}
	keys := make([]string, 0, 2*len(ids))
	for _, id := range ids {
		keys = append(keys, "mode:"+id)
	}
	for _, id := range ids {
		keys = append(keys, "pause:"+id)
	}
	vs, err := g.st.mget(ctx, "profile_read", keys)

	g.mu.Lock()
	defer g.mu.Unlock()
	if err != nil {
		clear(g.pauseUntil)
		return
	}
	for i, id := range ids {
		if g.routed[id] == nil && g.servers[id] == nil {
			continue // forgotten during the read
		}
		switch vs[i] {
		case "offline":
			e := g.modeLocked(id)
			e.val, e.unconfirmed = ModeOffline, false
		case "online":
			if e := g.modeLocked(id); !e.unconfirmed && e.confirmed <= seq {
				e.val = ModeOnline
			}
		default:
			delete(g.modes, id)
		}
		if until := parsePause(vs[len(ids)+i]); until > 0 {
			g.pauseUntil[id] = until
		} else {
			delete(g.pauseUntil, id)
		}
	}
}

// parsePause reads a pause:<id> value, {"until":<unix ms>,"by":"<userId>"}, and
// returns until; 0 for a missing or unreadable value.
func parsePause(v any) int64 {
	raw, ok := v.(string)
	if !ok {
		return 0
	}
	var p struct {
		Until int64 `json:"until"`
	}
	if json.Unmarshal([]byte(raw), &p) != nil {
		return 0
	}
	return p.Until
}

func (g *Guard) setMitigationGauge(s Settings) {
	on := s.JavaOffline.Mitigation || s.JavaOnline.Mitigation
	if g.m.nethernet {
		on = s.Bedrock.Mitigation
	}
	g.m.mitigationEnabled.Set(b2f(on))
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
