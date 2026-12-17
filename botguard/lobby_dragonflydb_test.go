//go:build dragonflydb

// The tag and the file name say dragonflydb, not dragonfly: "dragonfly" is a
// GOOS (DragonFly BSD), so that tag or a _dragonfly_test.go suffix would build
// this file only for that OS.

package botguard

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests run against a real Dragonfly in cache mode, the router-state
// store's build (LOBBY_DRAGONFLY_ADDR, e.g. a throwaway
// ghcr.io/dragonflydb/dragonfly:v1.40.1 --cache_mode=true). They prove the
// premise of pinning the waiting marker and the XUID record with STICK: a
// sticky key still expires by its TTL.

func newDragonflyStore(t *testing.T) *Store {
	addr := os.Getenv("LOBBY_DRAGONFLY_ADDR")
	if addr == "" {
		t.Skip("LOBBY_DRAGONFLY_ADDR is not set")
	}
	st, err := newLogicStore(t, addr)
	require.NoError(t, err)
	require.NoError(t, st.c.FlushAll(t.Context()).Err())
	return st
}

func TestStickyKeyStillExpires(t *testing.T) {
	st := newDragonflyStore(t)
	ctx := t.Context()
	pk := JavaPlayerKey(lsrc, "Steve")
	key := "lwm:" + lsid + ":" + pk
	require.NoError(t, st.PutWaitingMarker(ctx, lsid, pk, time.Now()))
	require.False(t, st.stickLogged.Load(), "Dragonfly must know STICK")
	// The session-end path, with a 2 s TTL in place of the 30 s grace.
	require.NoError(t, st.c.Expire(ctx, key, 2*time.Second).Err())
	time.Sleep(3 * time.Second)
	n, err := st.c.Exists(ctx, key).Result()
	require.NoError(t, err)
	assert.Zero(t, n, "a sticky key must still expire by its TTL")

	// The same through EndLobbyKeys' real call, after a refresh re-sent STICK.
	require.NoError(t, st.PutWaitingMarkerAndRecord(ctx, lsid, "b:1", "1", XUIDRecord{ServerID: lsid}))
	require.NoError(t, st.RefreshLobbyKeys(ctx, lsid, "b:1", "1"))
	require.NoError(t, st.EndLobbyKeys(ctx, lsid, "b:1", "1"))
	ttl, err := st.c.TTL(ctx, "lx:1").Result()
	require.NoError(t, err)
	assert.InDelta(t, waitingMarkerGrace.Seconds(), ttl.Seconds(), 1)
}

func TestStickReturnsOneOnNewKey(t *testing.T) {
	st := newDragonflyStore(t)
	ctx := t.Context()
	require.NoError(t, st.c.Set(ctx, "lwm:stick-probe", "1", time.Minute).Err())
	n, err := st.c.Do(ctx, "STICK", "lwm:stick-probe").Int64()
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)
}
