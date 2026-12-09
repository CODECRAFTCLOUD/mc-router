package botguard

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const rjSrv, rjSrc = "srv-1", "1.2.3.4"

func rejoinAt(t *testing.T, st *Store, at time.Time) bool {
	t.Helper()
	pass, err := st.Rejoin(t.Context(), rjSrv, rjSrc, at)
	require.NoError(t, err)
	return pass
}

func TestRejoinFirstKickThenPassAfter5s(t *testing.T) {
	st, mr, _ := newTestStore(t)
	assert.False(t, rejoinAt(t, st, t0), "first attempt is kicked")
	assert.True(t, mr.Exists("rj:srv-1:1.2.3.4"))
	assert.True(t, rejoinAt(t, st, t0.Add(5*time.Second)), "5 s later passes")
}

func TestRejoinEarlyRetryRestartsWait(t *testing.T) {
	st, _, _ := newTestStore(t)
	assert.False(t, rejoinAt(t, st, t0))
	assert.False(t, rejoinAt(t, st, t0.Add(3*time.Second)))
	assert.False(t, rejoinAt(t, st, t0.Add(7*time.Second)), "4 s after the last retry")
	assert.True(t, rejoinAt(t, st, t0.Add(12*time.Second)))
}

func TestRejoinWindowExpiresAfter10Min(t *testing.T) {
	st, _, _ := newTestStore(t)
	assert.False(t, rejoinAt(t, st, t0))
	late := t0.Add(10*time.Minute + time.Second)
	assert.False(t, rejoinAt(t, st, late), "outside the window: a new first attempt")
	assert.True(t, rejoinAt(t, st, late.Add(5*time.Second)))
}

func TestRejoinPassLastsTenMinutes(t *testing.T) {
	st, mr, _ := newTestStore(t)
	assert.False(t, rejoinAt(t, st, t0))
	pass := t0.Add(5 * time.Second)
	assert.True(t, rejoinAt(t, st, pass))
	assert.Equal(t, 10*time.Minute, mr.TTL("rj:srv-1:1.2.3.4"))
	assert.True(t, rejoinAt(t, st, pass.Add(time.Second)), "no challenge right after a pass")
	assert.True(t, rejoinAt(t, st, pass.Add(10*time.Minute-time.Second)))
	assert.False(t, rejoinAt(t, st, pass.Add(10*time.Minute+time.Second)), "the pass expired")
}

func TestRejoinHitInStoreFromOtherReplica(t *testing.T) {
	a, mr, _ := newTestStore(t)
	b, err := NewStore(newTestClient(t, mr.Addr()))
	require.NoError(t, err)
	assert.False(t, rejoinAt(t, a, t0), "replica A kicks")
	assert.True(t, rejoinAt(t, b, t0.Add(5*time.Second)), "replica B sees A's state")
	assert.True(t, rejoinAt(t, a, t0.Add(6*time.Second)), "and A sees B's pass")
}

func TestRejoinHitInLocalCacheWhenStoreLostTheKey(t *testing.T) {
	st, mr, _ := newTestStore(t)
	assert.False(t, rejoinAt(t, st, t0))
	mr.Del("rj:srv-1:1.2.3.4") // evicted
	assert.True(t, rejoinAt(t, st, t0.Add(5*time.Second)))
}

func TestRejoinStoreErrorFailsOpen(t *testing.T) {
	st, mr, _ := newTestStore(t)
	mr.SetError("LOADING")
	pass, err := st.Rejoin(t.Context(), rjSrv, rjSrc, t0)
	assert.Error(t, err)
	assert.True(t, pass)
}
