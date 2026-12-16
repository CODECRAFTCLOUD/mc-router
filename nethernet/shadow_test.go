package nethernet

import (
	"context"
	"net/http"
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

// Under an attack the identity check runs only when the bedrock profile
// filters: with it off a join without a valid identity is let through.
func TestShadowVerifiesOnlyWhenBedrockFilters(t *testing.T) {
	for _, tc := range []struct {
		mitigation bool
		want       int
	}{{false, http.StatusOK}, {true, http.StatusForbidden}} {
		f := newBotFixture(t, tc.mitigation)
		f.bot.Guard.ForceAttackForTest(sigServer)
		require.Equal(t, tc.mitigation, f.bot.Guard.Filtering(sigServer))
		addr := f.serve(t, 19132)
		resp, _ := sigDo(t, addr, sigReq{body: f.junkOffer(t)})
		require.NotNil(t, resp)
		assert.Equal(t, tc.want, resp.StatusCode, "bedrock.mitigation %v", tc.mitigation)
	}
}
