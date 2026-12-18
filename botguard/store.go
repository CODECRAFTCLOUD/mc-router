package botguard

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/sirupsen/logrus"
)

const (
	storeTimeout      = 20 * time.Millisecond
	markTimeout       = 500 * time.Millisecond // MarkKnownGood (at session end) and writeMode: off the join path
	knownGoodCacheTTL = 60 * time.Second
	knownGoodTTL      = 14 * 24 * time.Hour
	attackSeenTTL     = 7 * 24 * time.Hour // atkseen:<router>:<id>; a session longer than this can mint past an attack (accepted)
	xuidKeyTTL        = 2 * time.Minute
	rejoinWait        = 5 * time.Second
	rejoinWindow      = 10 * time.Minute
	rejoinPass        = 10 * time.Minute
	stateTTL          = 24 * time.Hour
	modeTTL           = 7 * 24 * time.Hour
	errorLogEvery     = time.Minute
	cacheSweepEvery   = time.Minute

	// The lobby keys (lobby_store.go). LobbyLoopLimit counts the waiting-lobby
	// hops of one wait: the first route, the "asleep, wakeable" return, the
	// drain and the bot-lobby pass, with room for two drain re-spins.
	lobbyFailTTL         = time.Hour
	lobbyLoopWindow      = 10 * time.Minute
	LobbyLoopLimit       = 6
	waitingMarkerTTL     = 60 * time.Second
	WaitingMarkerRefresh = 20 * time.Second
	waitingMarkerGrace   = 30 * time.Second
	botLobbyMarkerTTL    = 15 * time.Minute
	botLobbyRateTTL      = 120 * time.Second
)

// Store is the router state store (a dedicated Dragonfly). Every call has a
// 20 ms budget (the calls made when a session ends, 500 ms); callers fail open
// on any error, except the attack record read, which fails closed: no
// known-good mint. Errors are counted in state_store_errors_total once a Guard
// is built on the store with New.
type Store struct {
	c       *redis.Client
	m       *Metrics      // set by New
	timeout time.Duration // per call: storeTimeout unless SetTimeoutForTest

	mu      sync.Mutex
	kg      map[string]time.Time   // positive known-good answers, valid until
	rj      map[string]rejoinState // local rejoin states; the store write is asynchronous
	rjPeak  int                    // len(rj) since it was last rebuilt; Go maps never shrink
	sweptAt time.Time
	writes  sync.WaitGroup // asynchronous writes in flight
	// parseLogged is when an unreadable atkseen record was last logged, per key.
	parseLogged map[string]time.Time

	stickLogged      atomic.Bool  // the store's missing STICK was logged (lobby_store.go)
	answered, failed atomic.Int64 // calls since the guard's last tick
	loggedAt         atomic.Int64 // unix nanos of the last error log line
}

// NewStoreClient is the store client both routers use. It keeps two idle
// connections, so the first call after a quiet stretch does not dial inside
// its 20 ms budget (readiness review m10).
func NewStoreClient(addr, password string) *redis.Client {
	return redis.NewClient(&redis.Options{Addr: addr, Password: password, ContextTimeoutEnabled: true, MinIdleConns: 2})
}

// NewStore refuses a client without ContextTimeoutEnabled: without it go-redis
// ignores the per-call deadline and a slow store would stall joins.
func NewStore(c *redis.Client) (*Store, error) {
	if !c.Options().ContextTimeoutEnabled {
		return nil, errors.New("botguard: the redis client must set ContextTimeoutEnabled")
	}
	return &Store{c: c, timeout: storeTimeout, kg: map[string]time.Time{}, rj: map[string]rejoinState{},
		parseLogged: map[string]time.Time{}}, nil
}

// SetTimeoutForTest replaces the 20 ms per-call budget. Test-only: under a
// loaded test run a healthy miniredis call can miss 20 ms, so tests of logic
// (not of the budget) widen it. Call it before the store is used.
func (s *Store) SetTimeoutForTest(d time.Duration) { s.timeout = d }

// takeCalls returns and resets the calls answered and failed since the last take.
func (s *Store) takeCalls() (answered, failed int64) {
	return s.answered.Swap(0), s.failed.Swap(0)
}

// callsSoFar returns the calls answered and failed since the last take, and
// keeps them.
func (s *Store) callsSoFar() (answered, failed int64) {
	return s.answered.Load(), s.failed.Load()
}

// done records a call's outcome: redis.Nil is an answer; a cancelled caller
// (the client hung up) is neither, since the store did nothing wrong; anything
// else, a missed budget (DeadlineExceeded) included, counts as an error and
// is logged at most once a minute.
func (s *Store) done(op string, err error) error {
	if err == nil || errors.Is(err, redis.Nil) {
		s.answered.Add(1)
		return err
	}
	if errors.Is(err, context.Canceled) {
		return err
	}
	s.failed.Add(1)
	if s.m != nil {
		s.m.storeErrors.WithLabelValues(op).Inc()
	}
	now := time.Now().UnixNano()
	if last := s.loggedAt.Load(); now-last >= int64(errorLogEvery) && s.loggedAt.CompareAndSwap(last, now) {
		msg := "botguard: router state store unavailable; failing open"
		switch {
		case strings.HasPrefix(op, "lobby_"): // every lobby op fails closed to today's behaviour
			msg = "botguard: router state store unavailable; no lobby route: today's behaviour"
		case op == rejoinPassRead:
			msg = "botguard: router state store unavailable; rejoin pass not read: today's challenge, no lobby"
		case op == attackSeenRead:
			msg = "botguard: router state store unavailable; failing closed: no known-good mint"
		}
		logrus.WithError(err).WithField("op", op).Warn(msg)
	}
	return err
}

// sweepLocked drops expired local cache entries, at most once a minute.
func (s *Store) sweepLocked(now time.Time) {
	if now.Sub(s.sweptAt) < cacheSweepEvery {
		return
	}
	s.sweptAt = now
	for k, until := range s.kg {
		if !now.Before(until) {
			delete(s.kg, k)
		}
	}
	ms := now.UnixMilli()
	for k, st := range s.rj {
		if st.PassUntil <= ms && ms-st.First > rejoinWindow.Milliseconds() {
			delete(s.rj, k)
		}
	}
	if len(s.rj) <= s.rjPeak/2 { // rebuild, so a flood's buckets are freed (maps.Clone keeps the capacity)
		rj := make(map[string]rejoinState, len(s.rj))
		for k, v := range s.rj {
			rj[k] = v
		}
		s.rj = rj
		s.rjPeak = len(s.rj)
	}
}

// KnownGood reports whether source is known-good. On an error the caller
// treats the source as unknown and never refuses because of it.
func (s *Store) KnownGood(ctx context.Context, source string) (known bool, err error) {
	now := time.Now()
	s.mu.Lock()
	until, ok := s.kg[source]
	s.mu.Unlock()
	if ok && now.Before(until) {
		return true, nil
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	n, err := s.c.Exists(ctx, "kg:"+source).Result()
	if err = s.done("known_good", err); err != nil || n == 0 {
		return false, err
	}
	s.mu.Lock()
	s.sweepLocked(now)
	s.kg[source] = now.Add(knownGoodCacheTTL)
	s.mu.Unlock()
	return true, nil
}

// MarkKnownGood records source as known-good, qualified by serverID, for 14
// days (SET kg:<src> <id> EX 14d GET). added is true when the key was new.
func (s *Store) MarkKnownGood(ctx context.Context, source, serverID string) (added bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, max(s.timeout, markTimeout))
	defer cancel()
	err = s.done("mark_known_good", s.c.SetArgs(ctx, "kg:"+source, serverID, redis.SetArgs{TTL: knownGoodTTL, Get: true}).Err())
	if errors.Is(err, redis.Nil) { // no previous value
		return true, nil
	}
	return false, err
}

const attackSeenRead = "attack_seen_read"

// attackSeen reads atkseen:<router>:<id> records (unix ms) in one MGET and
// returns the latest; 0 when every key is missing. It runs when a session
// ends, off the join path, so it gets 500 ms.
func (s *Store) attackSeen(ctx context.Context, keys []string) (latest int64, err error) {
	ctx, cancel := context.WithTimeout(ctx, max(s.timeout, markTimeout))
	defer cancel()
	vs, err := s.c.MGet(ctx, keys...).Result()
	if err = s.done(attackSeenRead, err); err != nil {
		return 0, err
	}
	for i, v := range vs {
		if v == nil {
			continue
		}
		raw, _ := v.(string)
		ms, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			s.unreadableRecord(keys[i], raw)
			return 0, fmt.Errorf("an unreadable attack record %q: %w", raw, err)
		}
		latest = max(latest, ms)
	}
	return latest, nil
}

// unreadableRecord counts an atkseen value that is not unix ms, on its own op
// (a bad value is not a store outage, so it skips done and the store-down
// judgement), and logs it at most once per key per save interval.
func (s *Store) unreadableRecord(key, raw string) {
	if s.m != nil {
		s.m.storeErrors.WithLabelValues("attack_seen_parse").Inc()
	}
	now := time.Now()
	s.mu.Lock()
	for k, at := range s.parseLogged {
		if now.Sub(at) >= saveEvery {
			delete(s.parseLogged, k)
		}
	}
	_, recent := s.parseLogged[key]
	if !recent {
		s.parseLogged[key] = now
	}
	s.mu.Unlock()
	if !recent {
		logrus.WithFields(logrus.Fields{"key": key, "value": raw}).
			Warn("botguard: an unreadable attack record; no known-good mint for this server until it expires or is rewritten")
	}
}

// XUIDJoin counts one verified join of xuid on serverID in now's minute
// (INCR xuid:<sid>:<xuid>:<unix minute>, EX 120) and returns the count so far.
func (s *Store) XUIDJoin(ctx context.Context, serverID, xuid string, now time.Time) (count int64, err error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	key := fmt.Sprintf("xuid:%s:%s:%d", serverID, xuid, now.Unix()/60)
	var incr *redis.IntCmd
	_, err = s.c.Pipelined(ctx, func(p redis.Pipeliner) error {
		incr = p.Incr(ctx, key)
		p.Expire(ctx, key, xuidKeyTTL)
		return nil
	})
	if err = s.done("xuid", err); err != nil {
		return 0, err
	}
	return incr.Val(), nil
}

// mget reads keys in one call; a missing key is nil.
func (s *Store) mget(ctx context.Context, op string, keys []string) ([]any, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	vs, err := s.c.MGet(ctx, keys...).Result()
	return vs, s.done(op, err)
}

// setAll writes every key with the same TTL in one pipeline.
func (s *Store) setAll(ctx context.Context, op string, kv map[string][]byte, ttl time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	_, err := s.c.Pipelined(ctx, func(p redis.Pipeliner) error {
		for k, v := range kv {
			p.Set(ctx, k, v, ttl)
		}
		return nil
	})
	return s.done(op, err)
}

// get reads one key; found is false when it is missing.
func (s *Store) get(ctx context.Context, op, key string) (b []byte, found bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	b, err = s.c.Get(ctx, key).Bytes()
	if err = s.done(op, err); errors.Is(err, redis.Nil) {
		return nil, false, nil
	}
	return b, err == nil, err
}

// stickyMode writes mode:<id> unless it would put online over a live offline,
// which it leaves as it is, TTL included.
const stickyMode = `local v = redis.call('GET', KEYS[1])
if ARGV[1] == 'online' and v == 'offline' then return 0 end
redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
return 1`

// writeMode records a mode verdict at mode:<id> for 7 days (EVAL of stickyMode).
// It runs in the background, off the join path, so it gets 500 ms.
func (s *Store) writeMode(ctx context.Context, serverID string, m Mode) error {
	ctx, cancel := context.WithTimeout(ctx, max(s.timeout, markTimeout))
	defer cancel()
	return s.done("mode_write", s.c.Eval(ctx, stickyMode, []string{"mode:" + serverID}, m.String(), int(modeTTL.Seconds())).Err())
}
