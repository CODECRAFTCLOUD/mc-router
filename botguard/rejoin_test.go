package botguard

import (
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	mrserver "github.com/alicebob/miniredis/v2/server"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const rjSrv, rjSrc = "srv-1", "1.2.3.4"

func rejoinAt(t *testing.T, st *Store, at time.Time) bool {
	t.Helper()
	pass, err := st.Rejoin(t.Context(), rjSrv, rjSrc, at)
	require.NoError(t, err)
	st.writes.Wait() // the store write is asynchronous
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
	b, err := newLogicStore(t, mr.Addr())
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

func TestRejoinPassFromOtherReplicaIsHonouredAndKept(t *testing.T) {
	a, mr, _ := newTestStore(t)
	b, err := newLogicStore(t, mr.Addr())
	require.NoError(t, err)
	assert.False(t, rejoinAt(t, a, t0), "A kicks")
	assert.True(t, rejoinAt(t, b, t0.Add(9*time.Minute)), "B passes, valid until t0+19m")
	stored, err := mr.Get("rj:srv-1:1.2.3.4")
	require.NoError(t, err)
	assert.True(t, rejoinAt(t, a, t0.Add(10*time.Minute+30*time.Second)), "A honours B's pass")
	after, err := mr.Get("rj:srv-1:1.2.3.4")
	require.NoError(t, err)
	assert.Equal(t, stored, after, "and does not overwrite it")
}

func TestRejoinKickStandsWhenTheWriteFails(t *testing.T) {
	st, mr, m := newTestStore(t)
	mr.Server().SetPreHook(func(p *mrserver.Peer, cmd string, _ ...string) bool {
		if strings.EqualFold(cmd, "SET") {
			p.WriteError("ERR write refused")
			return true
		}
		return false
	})
	pass, err := st.Rejoin(t.Context(), rjSrv, rjSrc, t0)
	assert.NoError(t, err, "the decision does not wait for the write")
	assert.False(t, pass, "a failed write does not turn a kick into a pass")
	st.writes.Wait()
	assert.Equal(t, 1.0, testutil.ToFloat64(m.storeErrors.WithLabelValues("rejoin")), "the failed write is counted")
	assert.True(t, rejoinAt(t, st, t0.Add(5*time.Second)), "the local state still lets the retry pass")
}

func TestStoreRejoinCachePrunesAndShrinks(t *testing.T) {
	st, _, _ := newTestStore(t)
	for i := range 1000 {
		_, err := st.Rejoin(t.Context(), rjSrv, "198.51."+strconv.Itoa(i/256)+"."+strconv.Itoa(i%256), t0)
		require.NoError(t, err)
		st.writes.Wait() // one write at a time, so reads never queue behind 1000 writes
	}
	require.Len(t, st.rj, 1000)
	assert.Equal(t, 1000, st.rjPeak)
	// one more call past the window and a minute after the last sweep prunes every expired entry
	_, err := st.Rejoin(t.Context(), rjSrv, rjSrc, t0.Add(rejoinWindow+2*time.Minute))
	require.NoError(t, err)
	st.writes.Wait()
	assert.Len(t, st.rj, 1, "expired entries pruned")
	assert.Equal(t, 1, st.rjPeak, "the map was rebuilt once it shrank by half")
}

// Review finding F2: maps.Clone keeps the source map's capacity, so a rebuild
// with it would hold on to every bucket a flood grew.
func TestStoreRejoinRebuildFreesTheFloodsBuckets(t *testing.T) {
	st, _, _ := newTestStore(t)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	expired := rejoinState{First: t0.UnixMilli() - rejoinWindow.Milliseconds() - 1}
	st.mu.Lock()
	for i := range 130_000 {
		st.rj["rj:"+rjSrv+":"+strconv.Itoa(i)] = expired
	}
	st.rj["kept"] = rejoinState{First: t0.UnixMilli(), Last: t0.UnixMilli()}
	st.rjPeak = len(st.rj)
	st.sweepLocked(t0)
	st.mu.Unlock()
	require.Len(t, st.rj, 1)

	runtime.GC()
	runtime.ReadMemStats(&after)
	grew := int64(after.HeapInuse) - int64(before.HeapInuse)
	assert.Less(t, grew, int64(1<<20), "the rebuilt map holds %d bytes more heap than before the flood", grew)
	runtime.KeepAlive(st) // the store, and its map, stay live through the measurement
}
