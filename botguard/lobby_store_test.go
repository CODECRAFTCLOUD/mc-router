package botguard

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	lsid = "srv-1"
	lsrc = "203.0.113.7"
)

func TestLobbyKeysFormat(t *testing.T) {
	ctx := t.Context()
	now := time.UnixMilli(1_766_000_000_123)
	pk := JavaPlayerKey(lsrc, "Steve")
	require.Equal(t, "j:203.0.113.7:Steve", pk)
	require.Equal(t, "b:2535400000000001", BedrockPlayerKey("2535400000000001"))

	check := func(t *testing.T, mr interface {
		Keys() []string
		TTL(string) time.Duration
	}, want map[string]time.Duration) {
		t.Helper()
		var keys []string
		for k, ttl := range want {
			keys = append(keys, k)
			assert.Equal(t, ttl, mr.TTL(k), k)
		}
		assert.ElementsMatch(t, keys, mr.Keys())
	}

	t.Run("failure memory", func(t *testing.T) {
		st, mr, _ := newTestStore(t)
		require.NoError(t, st.MarkLobbyFailed(ctx, lsid, pk))
		check(t, mr, map[string]time.Duration{"lfm:srv-1:j:203.0.113.7:Steve": time.Hour})
		v, _ := mr.Get("lfm:srv-1:j:203.0.113.7:Steve")
		assert.Equal(t, "1", v)
	})
	t.Run("loop count", func(t *testing.T) {
		st, mr, _ := newTestStore(t)
		_, err := st.LobbyLoop(ctx, lsid, pk)
		require.NoError(t, err)
		check(t, mr, map[string]time.Duration{"llc:srv-1:j:203.0.113.7:Steve": 10 * time.Minute})
	})
	t.Run("waiting marker", func(t *testing.T) {
		st, mr, _ := newTestStore(t)
		require.NoError(t, st.PutWaitingMarker(ctx, lsid, pk, now))
		check(t, mr, map[string]time.Duration{"lwm:srv-1:j:203.0.113.7:Steve": time.Minute})
		v, _ := mr.Get("lwm:srv-1:j:203.0.113.7:Steve")
		assert.Equal(t, strconv.FormatInt(now.UnixMilli(), 10), v)
		held, err := st.WaitingMarker(ctx, lsid, pk)
		require.NoError(t, err)
		assert.True(t, held)
	})
	t.Run("waiting marker and xuid record", func(t *testing.T) {
		st, mr, _ := newTestStore(t)
		bpk := BedrockPlayerKey("2535400000000001")
		rec := XUIDRecord{ServerID: lsid, Host: "steve.uniz.host", Source: "203.0.113.7:51000"}
		require.NoError(t, st.PutWaitingMarkerAndRecord(ctx, lsid, bpk, "2535400000000001", rec))
		check(t, mr, map[string]time.Duration{
			"lwm:srv-1:b:2535400000000001": time.Minute,
			"lx:2535400000000001":          time.Minute,
		})
		raw, _ := mr.Get("lx:2535400000000001")
		var got XUIDRecord
		require.NoError(t, json.Unmarshal([]byte(raw), &got))
		assert.Equal(t, rec, got)
		assert.JSONEq(t, `{"serverId":"srv-1","host":"steve.uniz.host","source":"203.0.113.7:51000"}`, raw)

		mr.FastForward(40 * time.Second)
		require.NoError(t, st.RefreshLobbyKeys(ctx, lsid, bpk, "2535400000000001"))
		check(t, mr, map[string]time.Duration{
			"lwm:srv-1:b:2535400000000001": time.Minute,
			"lx:2535400000000001":          time.Minute,
		})
		require.NoError(t, st.EndLobbyKeys(ctx, lsid, bpk, "2535400000000001"))
		check(t, mr, map[string]time.Duration{
			"lwm:srv-1:b:2535400000000001": 30 * time.Second,
			"lx:2535400000000001":          30 * time.Second,
		})
	})
	t.Run("java refresh and end touch only the marker", func(t *testing.T) {
		st, mr, _ := newTestStore(t)
		require.NoError(t, st.PutWaitingMarker(ctx, lsid, pk, now))
		mr.FastForward(40 * time.Second)
		require.NoError(t, st.RefreshLobbyKeys(ctx, lsid, pk, ""))
		check(t, mr, map[string]time.Duration{"lwm:srv-1:j:203.0.113.7:Steve": time.Minute})
		require.NoError(t, st.EndLobbyKeys(ctx, lsid, pk, ""))
		check(t, mr, map[string]time.Duration{"lwm:srv-1:j:203.0.113.7:Steve": 30 * time.Second})
	})
	t.Run("bot-lobby marker", func(t *testing.T) {
		st, mr, _ := newTestStore(t)
		require.NoError(t, st.PutBotLobbyMarker(ctx, lsid, lsrc, strings.Repeat("x", 40), now))
		key := "lbm:srv-1:203.0.113.7:" + strings.Repeat("x", 16)
		check(t, mr, map[string]time.Duration{key: 15 * time.Minute})
		v, _ := mr.Get(key)
		assert.Equal(t, strconv.FormatInt(now.UnixMilli(), 10), v)
	})
	t.Run("bot-lobby rate", func(t *testing.T) {
		st, mr, _ := newTestStore(t)
		n, err := st.BotLobbySend(ctx, lsrc, now)
		require.NoError(t, err)
		assert.Equal(t, int64(1), n)
		n, err = st.BotLobbySend(ctx, lsrc, now)
		require.NoError(t, err)
		assert.Equal(t, int64(2), n)
		check(t, mr, map[string]time.Duration{"lbr:203.0.113.7:" + strconv.FormatInt(now.Unix()/60, 10): 120 * time.Second})
	})
}

func TestLobbyLoopCountsWithinWindow(t *testing.T) {
	st, mr, _ := newTestStore(t)
	pk := JavaPlayerKey(lsrc, "Steve")
	key := "llc:srv-1:" + pk
	for want := int64(1); want <= 3; want++ {
		n, err := st.LobbyLoop(t.Context(), lsid, pk)
		require.NoError(t, err)
		assert.Equal(t, want, n)
		mr.FastForward(time.Minute)
	}
	assert.LessOrEqual(t, mr.TTL(key), 10*time.Minute-3*time.Minute, "EXPIRE NX must not extend the window")
	mr.FastForward(10*time.Minute + time.Second)
	n, err := st.LobbyLoop(t.Context(), lsid, pk)
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)
}

func TestLobbyFailedAbsentIsFalse(t *testing.T) {
	st, _, _ := newTestStore(t)
	failed, err := st.LobbyFailed(t.Context(), lsid, JavaPlayerKey(lsrc, "Steve"))
	require.NoError(t, err)
	assert.False(t, failed)

	require.NoError(t, st.MarkLobbyFailed(t.Context(), lsid, JavaPlayerKey(lsrc, "Steve")))
	failed, err = st.LobbyFailed(t.Context(), lsid, JavaPlayerKey(lsrc, "Steve"))
	require.NoError(t, err)
	assert.True(t, failed)
}

func TestLobbyStoreErrorsReturnError(t *testing.T) {
	ctx := t.Context()
	now := time.Now()
	st, mr, _ := newTestStore(t)
	pk := JavaPlayerKey(lsrc, "Steve")
	st.SetTimeoutForTest(100 * time.Millisecond) // every call fails; do not wait a second on each
	mr.Close()

	_, err := st.LobbyFailed(ctx, lsid, pk)
	assert.Error(t, err, "LobbyFailed")
	assert.Error(t, st.MarkLobbyFailed(ctx, lsid, pk), "MarkLobbyFailed")
	_, err = st.LobbyLoop(ctx, lsid, pk)
	assert.Error(t, err, "LobbyLoop")
	_, err = st.WaitingMarker(ctx, lsid, pk)
	assert.Error(t, err, "WaitingMarker")
	assert.Error(t, st.PutWaitingMarker(ctx, lsid, pk, now), "PutWaitingMarker")
	assert.Error(t, st.PutWaitingMarkerAndRecord(ctx, lsid, "b:1", "1", XUIDRecord{}), "PutWaitingMarkerAndRecord")
	assert.Error(t, st.RefreshLobbyKeys(ctx, lsid, "b:1", "1"), "RefreshLobbyKeys")
	assert.Error(t, st.EndLobbyKeys(ctx, lsid, "b:1", "1"), "EndLobbyKeys")
	assert.Error(t, st.PutBotLobbyMarker(ctx, lsid, lsrc, "Steve", now), "PutBotLobbyMarker")
	_, err = st.BotLobbySend(ctx, lsrc, now)
	assert.Error(t, err, "BotLobbySend")
	held, err := st.RejoinPassHeld(ctx, lsid, lsrc, now)
	assert.Error(t, err, "RejoinPassHeld")
	assert.False(t, held, "no fail-open: the caller decides")
}

func TestStickUnknownCommandIsTolerated(t *testing.T) {
	hook := logrustest.NewGlobal()
	t.Cleanup(func() { logrus.StandardLogger().ReplaceHooks(make(logrus.LevelHooks)) })
	st, mr, _ := newTestStore(t) // miniredis has no STICK
	pk := JavaPlayerKey(lsrc, "Steve")
	require.NoError(t, st.PutWaitingMarker(t.Context(), lsid, pk, time.Now()))
	require.NoError(t, st.RefreshLobbyKeys(t.Context(), lsid, pk, ""))
	require.NoError(t, st.PutWaitingMarkerAndRecord(t.Context(), lsid, "b:1", "1", XUIDRecord{}))
	assert.True(t, mr.Exists("lwm:srv-1:"+pk))
	n := 0
	for _, e := range hook.AllEntries() {
		if strings.Contains(e.Message, "STICK") {
			n++
		}
	}
	assert.Equal(t, 1, n, "logged once")
}

func TestRejoinPassHeldNeverWrites(t *testing.T) {
	st, mr, _ := newTestStore(t)
	now := time.UnixMilli(1_766_000_000_000)
	key := "rj:" + lsid + ":" + lsrc
	put := func(passUntil int64) {
		v, _ := json.Marshal(rejoinState{First: now.UnixMilli(), Last: now.UnixMilli(), PassUntil: passUntil})
		require.NoError(t, mr.Set(key, string(v)))
	}
	held := func() bool {
		before := mr.Keys()
		h, err := st.RejoinPassHeld(t.Context(), lsid, lsrc, now)
		require.NoError(t, err)
		assert.Equal(t, before, mr.Keys())
		return h
	}

	assert.False(t, held(), "no key")
	put(now.UnixMilli() - 1) // before the future pass: a pass read is cached
	assert.False(t, held(), "pass in the past")
	put(now.UnixMilli() + 60_000)
	assert.True(t, held(), "pass in the future")
	v, _ := mr.Get(key)
	assert.Contains(t, v, strconv.FormatInt(now.UnixMilli()+60_000, 10), "the stored pass is untouched")
}

func TestJavaPlayerKeyCutsName(t *testing.T) {
	assert.Equal(t, "j:"+lsrc+":"+strings.Repeat("n", 16), JavaPlayerKey(lsrc, strings.Repeat("n", 40)))
	name := "a" + strings.Repeat("ñ", 8) // 17 bytes
	require.Len(t, name, 17)
	key := JavaPlayerKey(lsrc, name)
	want := "j:" + lsrc + ":" + name[:16]
	assert.Equal(t, want, key)
	assert.Equal(t, byte(0xC3), key[len(key)-1], "cut inside a character, raw bytes kept")
}

// M-3: a refresh cannot restore a lost marker, so it says so; the caller counts it.
func TestRefreshLobbyKeysLostMarkerIsAnError(t *testing.T) {
	st, mr, m := newTestStore(t)
	pk := JavaPlayerKey(lsrc, "Steve")
	require.NoError(t, st.PutWaitingMarker(t.Context(), lsid, pk, time.Now()))
	mr.FastForward(waitingMarkerTTL + time.Second)
	err := st.RefreshLobbyKeys(t.Context(), lsid, pk, "")
	assert.ErrorIs(t, err, ErrWaitingMarkerLost)
	assert.False(t, mr.Exists("lwm:srv-1:"+pk))
	assert.Equal(t, 0.0, testutil.ToFloat64(m.storeErrors.WithLabelValues("lobby_refresh")), "not a store outage")
}

// M-6: a lobby op falls back to today's behaviour; its log line must not say "failing open".
func TestLobbyStoreErrorLogSaysToday(t *testing.T) {
	hook := logrustest.NewGlobal()
	t.Cleanup(func() { logrus.StandardLogger().ReplaceHooks(make(logrus.LevelHooks)) })
	st, mr, _ := newTestStore(t)
	mr.SetError("LOADING")
	_, err := st.LobbyLoop(t.Context(), lsid, JavaPlayerKey(lsrc, "Steve"))
	require.Error(t, err)
	require.NotEmpty(t, hook.AllEntries())
	msg := hook.LastEntry().Message
	assert.NotContains(t, msg, "failing open")
	assert.Contains(t, msg, "today's behaviour")
}

// A pass found in the store is cached like Rejoin caches one, so a source
// whose pass came from another replica or the API does not hit the store on
// every join.
func TestRejoinPassHeldCachesAStorePass(t *testing.T) {
	st, mr, _ := newTestStore(t)
	now := time.UnixMilli(1_766_000_000_000)
	key := "rj:" + lsid + ":" + lsrc
	v, _ := json.Marshal(rejoinState{First: now.UnixMilli(), Last: now.UnixMilli(), PassUntil: now.UnixMilli() + 60_000})
	require.NoError(t, mr.Set(key, string(v)))
	held, err := st.RejoinPassHeld(t.Context(), lsid, lsrc, now)
	require.NoError(t, err)
	require.True(t, held)

	mr.SetError("LOADING")
	held, err = st.RejoinPassHeld(t.Context(), lsid, lsrc, now.Add(time.Second))
	require.NoError(t, err, "answered from the local cache")
	assert.True(t, held)
}

// I-1: the pass read is named for what failed, and its log line says the join
// gets today's challenge, not "failing open" or "no lobby route".
func TestRejoinPassReadErrorIsNamed(t *testing.T) {
	hook := logrustest.NewGlobal()
	t.Cleanup(func() { logrus.StandardLogger().ReplaceHooks(make(logrus.LevelHooks)) })
	st, mr, m := newTestStore(t)
	mr.SetError("LOADING")
	_, err := st.RejoinPassHeld(t.Context(), lsid, lsrc, time.Now())
	require.Error(t, err)
	assert.Equal(t, 1.0, testutil.ToFloat64(m.storeErrors.WithLabelValues("rejoin_pass_read")))
	require.NotEmpty(t, hook.AllEntries())
	msg := hook.LastEntry().Message
	assert.NotContains(t, msg, "failing open")
	assert.Contains(t, msg, "rejoin pass not read")
}
