package nethernet

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 8 workers busy and 64 queued: the next shadow check is skipped and counted,
// never waited for.
func TestShadowPoolDropsWhenFull(t *testing.T) {
	f := newBotFixture(t, false)
	f.run(t)
	started, release := make(chan struct{}, 64), make(chan struct{})
	defer close(release)
	block := func(context.Context) { started <- struct{}{}; <-release }
	for range 8 {
		f.bot.submitShadow(block)
	}
	for range 8 {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("a worker never started")
		}
	}
	for range 64 {
		f.bot.submitShadow(block)
	}
	assert.Equal(t, 0.0, testutil.ToFloat64(f.bot.Metrics.VerifyShadowDropped))

	done := make(chan struct{})
	go func() { f.bot.submitShadow(block); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		require.Fail(t, "submit blocked on a full queue")
	}
	assert.Equal(t, 1.0, testutil.ToFloat64(f.bot.Metrics.VerifyShadowDropped))
}
