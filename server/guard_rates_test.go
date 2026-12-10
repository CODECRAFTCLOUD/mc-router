package server

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/itzg/mc-router/botguard"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newRateGuard is a guard on mr whose rate limit flags are 200 and 5.
func newRateGuard(t *testing.T, mr *miniredis.Miniredis) *botguard.Guard {
	t.Helper()
	client := redis.NewClient(&redis.Options{Addr: mr.Addr(), ContextTimeoutEnabled: true})
	t.Cleanup(func() { _ = client.Close() })
	st, err := botguard.NewStore(client)
	require.NoError(t, err)
	st.SetTimeoutForTest(time.Second)
	return botguard.New(botguard.Config{Router: "mc-router", Node: "node-a",
		Defaults: botguard.Settings{K: 6, Floor: 5, ConnRateLimit: 200, ConnRateLimitPerIP: 5}},
		st, botguard.NewMetrics(prometheus.NewRegistry(), "mc_router", false))
}

// The limiter follows the store's rates, and a process taking over in a handover
// applies the same rates as the one before it.
func TestLimiterFollowsTheGuardsRates(t *testing.T) {
	mr := miniredis.RunT(t)
	require.NoError(t, mr.Set("settings", `{"connRateLimit":1000,"connRateLimitPerIp":20}`))
	old := newRateGuard(t, mr)
	require.NoError(t, old.Reload(t.Context()))
	oldL := newConnRateLimiter(200, 5)
	followGuardRates(old, oldL)
	global, perIP := oldL.limits()
	assert.Equal(t, [2]float64{1000, 20}, [2]float64{global, perIP}, "read before following")

	require.NoError(t, mr.Set("settings", `{"connRateLimit":3000,"connRateLimitPerIp":30}`))
	require.NoError(t, old.Reload(t.Context()))
	global, perIP = oldL.limits()
	assert.Equal(t, [2]float64{3000, 30}, [2]float64{global, perIP}, "a change after following")

	next := newRateGuard(t, mr)
	require.NoError(t, next.Reload(t.Context()))
	nextL := newConnRateLimiter(200, 5)
	followGuardRates(next, nextL)
	global, perIP = nextL.limits()
	assert.Equal(t, [2]float64{3000, 30}, [2]float64{global, perIP}, "the next process takes the same rates")
}
