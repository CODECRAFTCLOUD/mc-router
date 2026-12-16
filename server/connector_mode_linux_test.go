//go:build linux

package server

import (
	"testing"
	"time"

	"github.com/itzg/mc-router/botguard"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A session handed over before the backend's first packet is not observed by
// the adopter, and the pause itself reports no verdict.
func TestAdoptedSessionIsNotObserved(t *testing.T) {
	hold := make(chan struct{})
	l := newBotLab(t, botLabOpts{reply: encryptionRequest, hold: hold})
	conn := l.dial(t, botSrc, intentJoin)
	require.Eventually(t, func() bool { return len(l.c.sessionList()) == 1 }, 3*time.Second, 10*time.Millisecond,
		"the session is in the copy phase")

	paused := l.c.PauseAll()
	require.Len(t, paused, 1)
	for _, p := range paused {
		require.NoError(t, l.c.AdoptSession(p))
		p.Close()
	}
	close(hold)
	assert.Equal(t, encryptionRequest, readN(t, conn, len(encryptionRequest)))

	assert.Never(t, func() bool { return len(l.modeKeys()) > 0 }, 300*time.Millisecond, 10*time.Millisecond)
	l.closeAndWait(t, conn)
	assert.Equal(t, 0, testutil.CollectAndCount(l.m.ModeVerdicts))
	require.NoError(t, l.guard.Reload(t.Context()))
	assert.Equal(t, botguard.JavaOffline, l.guard.ProfileOf(botID))
}
