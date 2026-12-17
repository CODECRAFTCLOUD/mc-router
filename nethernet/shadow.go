package nethernet

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/itzg/mc-router/botguard"
	"github.com/sirupsen/logrus"
)

// Numbers from the bot-join protection spec's §New numbers table (2026-12-09).
const (
	shadowWorkers      = 8  // Bedrock shadow Verify pool
	shadowQueue        = 64 // its queue
	xuidJoinsPerMinute = 3  // verified joins per Xbox account per server under attack
	knownGoodSession   = 10 * time.Minute
)

// BotJoin is the bot-join protection the signal server and the relay share:
// the detector, the router state store, their metrics and the bounded pool
// that runs the stage-1 shadow identity checks. A nil *BotJoin (no store
// address) leaves every join as it was before the feature.
type BotJoin struct {
	Guard   *botguard.Guard
	Store   *botguard.Store
	Metrics *botguard.Metrics
	routes  *RouteTable // read at mint time: whether the server mints now
	shadow  chan func(context.Context)
}

func NewBotJoin(g *botguard.Guard, st *botguard.Store, m *botguard.Metrics, routes *RouteTable) *BotJoin {
	return &BotJoin{Guard: g, Store: st, Metrics: m, routes: routes, shadow: make(chan func(context.Context), shadowQueue)}
}

// Run runs the detector and the shadow pool's workers until ctx is done.
func (b *BotJoin) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range shadowWorkers {
		wg.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case job := <-b.shadow:
					job(ctx)
				}
			}
		})
	}
	b.Guard.Run(ctx)
	wg.Wait()
}

// submitShadow queues a shadow check; with the queue full it is skipped and
// counted, never waited for.
func (b *BotJoin) submitShadow(job func(context.Context)) {
	select {
	case b.shadow <- job:
	default:
		b.Metrics.VerifyShadowDropped.Inc()
	}
}

// shadowResult is the verify_shadow_total result label of a Verify outcome.
func shadowResult(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrNoSigningKeys):
		return "unavailable"
	default:
		return "refused"
	}
}

// mint records a session's source as known-good when the session was bound,
// stayed open at least knownGoodSession, its server mints now (its current
// route, so a revoke during the session stops the mint) and its source may be
// known-good. A session that overlapped an attack never mints (DEVIATIONS
// #1961), and a lobby session never does (spec I-23). The attack check and
// the store write run off the caller's lock.
func (b *BotJoin) mint(s Session, bound bool, created time.Time) {
	if b == nil || !bound || s.Lobby || s.ServerID == "" || time.Since(created) < knownGoodSession || !b.routes.mints(s.ServerID) {
		return
	}
	src, ok := botguard.Source(s.SignalIP, s.SignalIPTrusted)
	if !ok {
		return
	}
	go func() {
		ctx := context.Background()
		if b.Guard.AttackDuring(ctx, s.ServerID, created) {
			return
		}
		added, err := b.Store.MarkKnownGood(ctx, src, s.ServerID)
		if err == nil && added {
			b.Metrics.KnownGoodAdded.WithLabelValues(s.ServerID).Inc()
		}
	}()
}

// botAttempt counts one POST /v1/join for a routed server and, under attack while
// the bedrock profile filters, checks it. It answers the client itself and
// returns false when the join is refused; checked is true when Verify already
// ran (no shadow check is then needed). An uncounted join (its player holds a
// waiting marker, spec N-1; at most one a minute) is kept out of the detector
// but is checked as any other.
func (j *join) botAttempt(ctx context.Context, offer []byte, b Backend, uncounted bool) (checked, ok bool) {
	bot, s := j.s.o.Bot, j.s
	id := b.ServerID
	if bot == nil || id == "" {
		return false, true
	}
	switch {
	case j.localPort != s.o.SignalPort:
		// Ruling 5: every legacy join comes from the relay's address, so it is
		// counted for the legacy-rate alert but never fed to the detector.
		bot.Metrics.JoinAttempts.WithLabelValues(id, "unknown", "legacy").Inc()
	case uncounted: // the detector only: a crowd released from the waiting lobby is not a join burst
	default:
		key, canKnow := botguard.Source(j.src, j.trusted)
		known := false
		if canKnow {
			known, _ = bot.Store.KnownGood(ctx, key) // an error counts as unknown, never refuses
		} else {
			key = j.src.String()
		}
		bot.Guard.Attempt(id, key, known)
	}
	// UnderAttack includes the attack shared through the store for every routed
	// server, so a legacy join (spread over every router pod by the -nn-legacy
	// Services) is checked on any pod: up to about 20 s after the attack starts
	// elsewhere (the writer's save, then this pod's), and until up to about 40 s
	// after it ends (the key's 30 s TTL after the last write).
	if !(bot.Guard.Filtering(id) && bot.Guard.UnderAttack(id)) {
		return false, true
	}
	return true, j.verifyUnderAttack(ctx, offer, id)
}

// verifyUnderAttack: every join, known-good included (an address can be
// shared), must carry a verified Xbox identity, at most xuidJoinsPerMinute per
// account per server. Missing signing keys and store errors let it through.
func (j *join) verifyUnderAttack(ctx context.Context, offer []byte, id string) bool {
	s, bot := j.s, j.s.o.Bot
	who, err := j.verify(ctx, offer)
	switch {
	case errors.Is(err, ErrNoSigningKeys): // Ruling 6: fail open, alerted on
		j.unverified = true // counted by answer once the join is really let through
		return true
	case err != nil:
		s.identityRefused(err, id, "nethernet: join refused under a bot attack")
		j.reply(http.StatusForbidden, nil, nil, "bot_forbidden")
		return false
	}
	n, err := bot.Store.XUIDJoin(ctx, id, who.XUID, s.now())
	if err == nil && n > xuidJoinsPerMinute {
		logrus.WithFields(logrus.Fields{"serverId": id, "xuid": who.XUID}).Debug("nethernet: per-account join cap under a bot attack")
		j.reply(http.StatusServiceUnavailable, nil, nil, "bot_xuid_limit")
		return false
	}
	return true
}
