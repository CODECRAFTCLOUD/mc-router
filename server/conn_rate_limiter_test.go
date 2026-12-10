package server

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConnRateLimiterPerIPDoesNotStarveOtherClients(t *testing.T) {
	l := newConnRateLimiter(1000, 5)
	now := time.Now()

	flood := netip.MustParseAddr("203.0.113.7")
	victim := netip.MustParseAddr("198.51.100.9")

	// Burst is 4x the rate, so the 21st connection in the same instant is over.
	for i := 0; i < 20; i++ {
		ok, _, _ := l.allow(flood, now)
		require.Truef(t, ok, "connection %d from the flooding IP should be within its burst", i)
	}

	ok, scope, logIt := l.allow(flood, now)
	assert.False(t, ok)
	assert.Equal(t, "per_ip", scope)
	assert.True(t, logIt, "the first rejection for a source should be logged")

	_, _, logIt = l.allow(flood, now)
	assert.False(t, logIt, "further rejections within the sample window stay quiet")

	// The whole point: the flood spends its own budget, not everyone's.
	ok, _, _ = l.allow(victim, now)
	assert.True(t, ok)
}

func TestConnRateLimiterExemptsPrivateSources(t *testing.T) {
	l := newConnRateLimiter(0, 1)
	now := time.Now()

	// The status prober opens one connection per hosted server in a burst.
	prober := netip.MustParseAddr("10.244.155.135")
	for i := 0; i < 50; i++ {
		ok, _, _ := l.allow(prober, now)
		require.Truef(t, ok, "in-cluster connection %d must not be throttled", i)
	}
}

func TestConnRateLimiterGlobalTier(t *testing.T) {
	l := newConnRateLimiter(10, 0)
	now := time.Now()

	client := netip.MustParseAddr("203.0.113.7")
	for i := 0; i < 20; i++ {
		ok, _, _ := l.allow(client, now)
		require.Truef(t, ok, "connection %d should be within the global burst", i)
	}

	ok, scope, _ := l.allow(client, now)
	assert.False(t, ok)
	assert.Equal(t, "global", scope)

	// Tokens refill with time rather than staying wedged.
	ok, _, _ = l.allow(client, now.Add(time.Second))
	assert.True(t, ok)
}

func TestConnRateLimiterEvictsIdleSources(t *testing.T) {
	l := newConnRateLimiter(0, 5)
	now := time.Now()

	ok, _, _ := l.allow(netip.MustParseAddr("203.0.113.7"), now)
	require.True(t, ok)
	assert.Equal(t, 1, l.tracked())

	ok, _, _ = l.allow(netip.MustParseAddr("203.0.113.8"), now.Add(ipIdleTTL+ipSweepEvery))
	require.True(t, ok)
	assert.Equal(t, 1, l.tracked(), "the idle source should have been swept")
}

// limits reads the limiter's rates per second, 0 for a tier that is off.
func (l *connRateLimiter) limits() (global, perIP float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.global != nil {
		global = float64(l.global.Limit())
	}
	return global, float64(l.perIPRate)
}

func TestSetRatesAppliesToExistingIPs(t *testing.T) {
	l := newConnRateLimiter(1000, 5)
	now := time.Now()
	ip := netip.MustParseAddr("203.0.113.7")
	for range 20 { // the burst of 4x5
		ok, _, _ := l.allow(ip, now)
		require.True(t, ok)
	}
	ok, _, _ := l.allow(ip, now)
	require.False(t, ok, "the burst is spent")

	l.SetRates(100, 50)
	allowed := 0
	for range 100 {
		if ok, _, _ := l.allow(ip, now.Add(time.Second)); ok {
			allowed++
		}
	}
	// SetLimit advances the bucket by the wall clock, past now: up to one token less
	assert.InDelta(t, 50, allowed, 1, "a second at the new rate, not 5")
	assert.Equal(t, 1, l.tracked(), "the same entry, not a fresh one with a full burst")
	global, perIP := l.limits()
	assert.Equal(t, 100.0, global)
	assert.Equal(t, 50.0, perIP)
}

// Review M6: SetRates reports a change, so the router logs only a real one.
func TestSetRatesReportsAChange(t *testing.T) {
	l := newConnRateLimiter(200, 5)
	assert.False(t, l.SetRates(200, 5), "the same rates")
	assert.True(t, l.SetRates(300, 5), "global")
	assert.True(t, l.SetRates(300, 6), "per IP")
	assert.True(t, l.SetRates(0, 6), "global off")
	assert.False(t, l.SetRates(-1, 6), "off either way")
}
