package botguard

import (
	"context"
	"net"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	mrserver "github.com/alicebob/miniredis/v2/server"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestClient returns a client whose pool already holds a connection: a dial
// inside a call's 20 ms budget can miss it under the gate's parallel load.
func newTestClient(t *testing.T, addr string) *redis.Client {
	c := redis.NewClient(&redis.Options{Addr: addr, ContextTimeoutEnabled: true})
	t.Cleanup(func() { _ = c.Close() })
	require.NoError(t, c.Ping(t.Context()).Err())
	return c
}

// newLogicStore is a store for tests of logic, not of the 20 ms budget: under
// the gate's parallel load a healthy miniredis call can miss 20 ms, and every
// timeout also discards its connection. TestStoreKnownGoodTimesOutFailsOpen
// keeps the real budget.
func newLogicStore(t *testing.T, addr string) (*Store, error) {
	st, err := NewStore(newTestClient(t, addr))
	if st != nil {
		st.SetTimeoutForTest(time.Second)
	}
	return st, err
}

// newTestStore returns a store on a fresh miniredis, with metrics attached the
// way New attaches them.
func newTestStore(t *testing.T) (*Store, *miniredis.Miniredis, *Metrics) {
	mr := miniredis.RunT(t)
	st, err := newLogicStore(t, mr.Addr())
	require.NoError(t, err)
	m := NewMetrics(prometheus.NewRegistry(), "mc_router", false)
	st.m = m
	return st, mr, m
}

func TestStoreRefusesClientWithoutContextTimeouts(t *testing.T) {
	mr := miniredis.RunT(t)
	c := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = c.Close() })
	_, err := NewStore(c)
	assert.Error(t, err)
}

func TestStoreKnownGoodTimesOutFailsOpen(t *testing.T) {
	t.Run("store error", func(t *testing.T) {
		st, mr, m := newTestStore(t)
		mr.SetError("LOADING")
		known, err := st.KnownGood(t.Context(), "1.2.3.4")
		assert.Error(t, err)
		assert.False(t, known)
		assert.Equal(t, 1.0, testutil.ToFloat64(m.storeErrors.WithLabelValues("known_good")))
		ok, failed := st.takeCalls()
		assert.Equal(t, [2]int64{0, 1}, [2]int64{ok, failed})
	})

	t.Run("a listener that never answers", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })
		go func() { // accept and hold every connection, never answer
			var held []net.Conn
			defer func() {
				for _, c := range held {
					_ = c.Close()
				}
			}()
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				held = append(held, c)
			}
		}()
		c := redis.NewClient(&redis.Options{Addr: ln.Addr().String(), ContextTimeoutEnabled: true})
		t.Cleanup(func() { _ = c.Close() })
		st, err := NewStore(c)
		require.NoError(t, err)
		m := NewMetrics(prometheus.NewRegistry(), "mc_router", false)
		st.m = m

		_, _ = st.KnownGood(t.Context(), "1.2.3.4") // warm the pool and its goroutines
		before := runtime.NumGoroutine()
		var took []time.Duration
		for range 20 {
			start := time.Now()
			known, err := st.KnownGood(t.Context(), "1.2.3.4")
			took = append(took, time.Since(start))
			assert.Error(t, err)
			assert.False(t, known, "an error is never known-good, and never a refusal")
		}
		// The median, not every call: under the gate's parallel package load a
		// timer can fire a few ms late. Without the 20 ms budget each call would
		// wait for go-redis's 3 s read timeout.
		slices.Sort(took)
		assert.Less(t, took[len(took)/2], 25*time.Millisecond, "median of %v", took)
		assert.Less(t, took[len(took)-1], 100*time.Millisecond, "slowest of %v", took)
		assert.Equal(t, 21.0, testutil.ToFloat64(m.storeErrors.WithLabelValues("known_good")))
		assert.Eventually(t, func() bool { return runtime.NumGoroutine() <= before+2 }, time.Second, 10*time.Millisecond,
			"no goroutine leak: before %d", before)
	})
}

// A client that hung up cancels the caller's context: that is not a store
// failure, so it counts neither as an error nor towards store_down.
func TestStoreCallerCancelIsNotAStoreError(t *testing.T) {
	st, _, m := newTestStore(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	known, err := st.KnownGood(ctx, "1.2.3.4")
	assert.Error(t, err)
	assert.False(t, known)
	assert.Equal(t, 0.0, testutil.ToFloat64(m.storeErrors.WithLabelValues("known_good")))
	ok, failed := st.takeCalls()
	assert.Equal(t, [2]int64{0, 0}, [2]int64{ok, failed})
}

func TestStoreMarkKnownGoodReportsAddedOnlyOnce(t *testing.T) {
	st, _, _ := newTestStore(t)
	added, err := st.MarkKnownGood(t.Context(), "1.2.3.4", "srv-1")
	require.NoError(t, err)
	assert.True(t, added)
	added, err = st.MarkKnownGood(t.Context(), "1.2.3.4", "srv-2")
	require.NoError(t, err)
	assert.False(t, added, "a refresh is not an addition")
	known, err := st.KnownGood(t.Context(), "1.2.3.4")
	require.NoError(t, err)
	assert.True(t, known)
	known, err = st.KnownGood(t.Context(), "5.6.7.8")
	require.NoError(t, err)
	assert.False(t, known)
}

func TestStoreKnownGoodValueIsServerID(t *testing.T) {
	st, mr, _ := newTestStore(t)
	_, err := st.MarkKnownGood(t.Context(), "2001:db8:1:2::/64", "srv-1")
	require.NoError(t, err)
	_, err = st.MarkKnownGood(t.Context(), "2001:db8:1:2::/64", "srv-2")
	require.NoError(t, err)
	v, err := mr.Get("kg:2001:db8:1:2::/64")
	require.NoError(t, err)
	assert.Equal(t, "srv-2", v, "the server that qualified it last")
	assert.Equal(t, 14*24*time.Hour, mr.TTL("kg:2001:db8:1:2::/64"))
}

func TestStoreKnownGoodPositiveAnswerIsCached(t *testing.T) {
	st, mr, _ := newTestStore(t)
	require.NoError(t, mr.Set("kg:1.2.3.4", "srv-1"))
	known, err := st.KnownGood(t.Context(), "1.2.3.4")
	require.NoError(t, err)
	require.True(t, known)
	mr.SetError("LOADING")
	known, err = st.KnownGood(t.Context(), "1.2.3.4")
	assert.NoError(t, err, "answered from the local cache")
	assert.True(t, known)
}

func TestStoreXUIDJoinCountsPerMinute(t *testing.T) {
	st, mr, _ := newTestStore(t)
	now := time.Unix(60*30_000_000+10, 0)
	for want := int64(1); want <= 3; want++ {
		n, err := st.XUIDJoin(t.Context(), "srv-1", "2535400000000001", now.Add(time.Duration(want)*time.Second))
		require.NoError(t, err)
		assert.Equal(t, want, n)
	}
	key := "xuid:srv-1:2535400000000001:30000000"
	assert.Equal(t, 2*time.Minute, mr.TTL(key))
	n, err := st.XUIDJoin(t.Context(), "srv-1", "2535400000000001", now.Add(time.Minute))
	require.NoError(t, err)
	assert.Equal(t, int64(1), n, "a new minute")
	n, err = st.XUIDJoin(t.Context(), "srv-2", "2535400000000001", now)
	require.NoError(t, err)
	assert.Equal(t, int64(1), n, "per server")
}

func TestStoreSetTimeoutForTestWidensTheBudget(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	c := redis.NewClient(&redis.Options{Addr: ln.Addr().String(), ContextTimeoutEnabled: true})
	t.Cleanup(func() { _ = c.Close() })
	st, err := NewStore(c)
	require.NoError(t, err)
	st.SetTimeoutForTest(100 * time.Millisecond)
	start := time.Now()
	_, err = st.KnownGood(t.Context(), "1.2.3.4") // the listener never answers
	assert.Error(t, err)
	assert.GreaterOrEqual(t, time.Since(start), 90*time.Millisecond, "waited for the widened budget, not 20 ms")
}

// MarkKnownGood runs when a session ends, off the join path: it gets 500 ms, not
// the 20 ms lookup budget, so a slow store does not lose mints.
func TestStoreMarkKnownGoodOutlastsTheLookupBudget(t *testing.T) {
	mr := miniredis.RunT(t)
	st, err := NewStore(newTestClient(t, mr.Addr())) // the real 20 ms budget
	require.NoError(t, err)
	mr.Server().SetPreHook(func(_ *mrserver.Peer, cmd string, _ ...string) bool {
		if strings.EqualFold(cmd, "SET") {
			time.Sleep(100 * time.Millisecond)
		}
		return false
	})
	added, err := st.MarkKnownGood(t.Context(), "1.2.3.4", "srv-1")
	require.NoError(t, err)
	assert.True(t, added)
	assert.True(t, mr.Exists("kg:1.2.3.4"))
}

// Readiness review m10: both routers keep idle connections ready, so the first
// call after a quiet stretch does not dial inside its 20 ms budget.
func TestNewStoreClientKeepsIdleConnections(t *testing.T) {
	c := NewStoreClient("127.0.0.1:1", "pw")
	t.Cleanup(func() { _ = c.Close() })
	o := c.Options()
	assert.Equal(t, 2, o.MinIdleConns)
	assert.True(t, o.ContextTimeoutEnabled, "NewStore refuses a client without it")
	assert.Equal(t, "pw", o.Password)
}
