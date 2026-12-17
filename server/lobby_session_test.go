package server

import (
	"fmt"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/itzg/mc-router/mcproto"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// joinAndDrain is joinOn that reads the whole answer, so a lobby that sends
// more than the socket buffers still gets it all written.
func (l *lobbyLab) joinAndDrain(t *testing.T, host string, intent mcproto.State, name string) string {
	t.Helper()
	old := l.host
	l.host = host
	conn := l.dialAs(t, botSrc, intent, name)
	l.host = old
	got := reply(conn)
	go func() {
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.Copy(io.Discard, conn)
	}()
	return got
}

// sessionsEnded waits until no session is counted.
func (l *lobbyLab) sessionsEnded(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool { return atomic.LoadInt32(&l.c.totalActiveConnections) == 0 },
		5*time.Second, 10*time.Millisecond, "the session ended")
}

func (l *lobbyLab) failed(name string) func() bool {
	return func() bool { return l.mr.Exists("lfm:" + botID + ":" + pkOf(name)) }
}

// assertNoFailure waits until the session's end is settled (its marker set to
// the grace) and checks that no failure memory was written.
func (l *lobbyLab) assertNoFailure(t *testing.T, name string) {
	t.Helper()
	l.sessionsEnded(t)
	require.Eventually(t, func() bool {
		ttl := l.mr.TTL("lwm:" + botID + ":" + pkOf(name))
		return ttl > 0 && ttl <= 30*time.Second
	}, 3*time.Second, 10*time.Millisecond, "the session's end set the marker's grace")
	assert.Never(t, l.failed(name), 300*time.Millisecond, 10*time.Millisecond)
	assert.Equal(t, 0.0, testutil.ToFloat64(l.lm.FailWrites.WithLabelValues("waiting")))
}

func shortRefresh(t *testing.T, d time.Duration) {
	old := waitingMarkerRefresh
	waitingMarkerRefresh = d
	t.Cleanup(func() { waitingMarkerRefresh = old })
}

func TestLobbySessionRefreshesMarker(t *testing.T) {
	shortRefresh(t, 20*time.Millisecond)
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{asleep: true}})
	l.waiting.hold = make(chan struct{})
	key := "lwm:" + botID + ":" + pkOf("steve")

	require.Equal(t, waitingHi, l.joinAndDrain(t, botHost, intentJoin, "steve"))
	require.Equal(t, 60*time.Second, l.mr.TTL(key))
	l.mr.FastForward(30 * time.Second)
	assert.Eventually(t, func() bool { return l.mr.TTL(key) == 60*time.Second }, 2*time.Second, 5*time.Millisecond,
		"the open session renewed the marker")

	l.mr.Del(key) // a store restart: the refresh writes the marker again (ruling R-3)
	assert.Eventually(t, func() bool { return l.mr.Exists(key) }, 2*time.Second, 5*time.Millisecond)

	close(l.waiting.hold)
	l.sessionsEnded(t)
	assert.Eventually(t, func() bool { ttl := l.mr.TTL(key); return ttl > 0 && ttl <= 30*time.Second },
		2*time.Second, 5*time.Millisecond, "the marker lives 30 s past the session")
}

func TestLobbySessionBelowThresholdWritesFailure(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{asleep: true}})
	l.waitingH.next.Store(true)
	l.waiting.extra.Store(4 << 10)

	require.Equal(t, waitingHi, l.joinAndDrain(t, botHost, intentJoin, "steve"))
	require.Eventually(t, l.failed("steve"), 3*time.Second, 10*time.Millisecond)
	assert.Equal(t, 1.0, testutil.ToFloat64(l.lm.FailWrites.WithLabelValues("waiting")))
	assert.Equal(t, time.Hour, l.mr.TTL("lfm:"+botID+":"+pkOf("steve")))

	assert.Contains(t, l.joinOn(t, botHost, intentJoin, "steve"), wakeKickText, "today's behaviour")
	assert.Equal(t, 1.0, l.fallbacks("waiting", "failure_memory"))
}

func TestLobbySessionReachedWritesNothing(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{asleep: true}})
	l.waitingH.next.Store(true)
	l.waiting.extra.Store(128 << 10)

	require.Equal(t, waitingHi, l.joinAndDrain(t, botHost, intentJoin, "steve"))
	l.assertNoFailure(t, "steve")
	assert.Equal(t, int32(0), l.waitingH.checks.Load(), "a session that reached the game is not judged")
}

// Ruling M14: only the lobby's own transfers are exempt.
func TestLobbyTransferArrivalNeverWritesFailure(t *testing.T) {
	cases := map[string]struct {
		host  string
		setup func(l *lobbyLab)
	}{
		"on the lobby name": {host: lobbyHost},
		"waiting marker held": {host: botHost, setup: func(l *lobbyLab) {
			require.NoError(t, l.mr.Set("lwm:"+botID+":"+pkOf("steve"), "1"))
		}},
		"rejoin pass held": {host: botHost, setup: func(l *lobbyLab) {
			v := `{"first":1,"last":1,"passUntil":` + itoa(l.clk.now().Add(10*time.Minute).UnixMilli()) + `}`
			require.NoError(t, l.mr.Set("rj:"+botID+":"+botSrc, v))
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{asleep: true}})
			l.waitingH.next.Store(true)
			l.waiting.extra.Store(4 << 10)
			if tc.setup != nil {
				tc.setup(l)
			}
			require.Equal(t, waitingHi, l.joinAndDrain(t, tc.host, intentXfer, "steve"))
			l.assertNoFailure(t, "steve")
			assert.Equal(t, int32(0), l.waitingH.checks.Load())
		})
	}
}

func TestForeignTransferArrivalCanWriteFailure(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{asleep: true}})
	l.waitingH.next.Store(true)
	l.waiting.extra.Store(4 << 10)

	require.Equal(t, waitingHi, l.joinAndDrain(t, botHost, intentXfer, "steve"))
	assert.Eventually(t, l.failed("steve"), 3*time.Second, 10*time.Millisecond,
		"a transfer from another server is not the lobby's")
}

func TestTypedLobbyNameArrivalCanWriteFailure(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{asleep: true}})
	l.waitingH.next.Store(true)
	l.waiting.extra.Store(4 << 10)

	require.Equal(t, waitingHi, l.joinAndDrain(t, lobbyHost, intentJoin, "steve"))
	assert.Eventually(t, l.failed("steve"), 3*time.Second, 10*time.Millisecond)
}

func TestUnhealthyDuringSessionWritesNothing(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{asleep: true}})
	l.waitingH.next.Store(true)
	l.waiting.extra.Store(4 << 10)
	l.waiting.hold = make(chan struct{})

	require.Equal(t, waitingHi, l.joinAndDrain(t, botHost, intentJoin, "steve"))
	l.waitingH.flipUnhealthy() // went unhealthy during the session
	l.waitingH.healthy.Store(true)
	close(l.waiting.hold)
	require.Eventually(t, func() bool { return l.waitingH.checks.Load() == 1 }, 3*time.Second, 10*time.Millisecond,
		"judged after the next check")
	l.assertNoFailure(t, "steve")
}

// Ruling M5: the end is judged against the next health check, not a cached one.
func TestFailureJudgedAfterNextHealthCheck(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{asleep: true}})
	l.waiting.extra.Store(4 << 10)

	require.Equal(t, waitingHi, l.joinAndDrain(t, botHost, intentJoin, "steve"))
	require.Eventually(t, func() bool { return l.waitingH.checks.Load() == 1 }, 3*time.Second, 10*time.Millisecond)
	l.assertNoFailure(t, "steve") // the next check found no marker

	l.waitingH.next.Store(true)
	require.Equal(t, waitingHi, l.joinAndDrain(t, botHost, intentJoin, "steve"))
	assert.Eventually(t, l.failed("steve"), 3*time.Second, 10*time.Millisecond, "the next check passed")
}

// I-23: a lobby session never mints, however long it lasts.
func TestLobbySessionNeverMints(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{asleep: true, mint: true}})
	l.waiting.hold = make(chan struct{})

	require.Equal(t, waitingHi, l.joinAndDrain(t, botHost, intentJoin, "steve"))
	l.clk.advance(knownGoodSession + time.Minute)
	close(l.waiting.hold)
	l.sessionsEnded(t)
	assert.Never(t, func() bool { return l.mr.Exists("kg:" + botSrc) }, 300*time.Millisecond, 10*time.Millisecond)
	assert.Equal(t, 0, testutil.CollectAndCount(l.m.KnownGoodAdded))
}

// A bot-lobby session writes no failure memory and no marker (N-9).
func TestBotLobbySessionWritesNothing(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{mitigation: true}})
	l.botH.next.Store(true)
	l.waitingH.next.Store(true)
	l.botLobby.extra.Store(4 << 10)
	l.guard.ForceAttackForTest(botID)

	require.Equal(t, botLobbyHi, l.joinAndDrain(t, botHost, intentJoin, "steve"))
	l.sessionsEnded(t)
	assert.Never(t, func() bool {
		return l.mr.Exists("lfm:"+botID+":"+pkOf("steve")) || l.mr.Exists("lwm:"+botID+":"+pkOf("steve"))
	}, 300*time.Millisecond, 10*time.Millisecond)
	assert.Equal(t, int32(0), l.botH.checks.Load()+l.waitingH.checks.Load())
}

func itoa(v int64) string { return fmt.Sprint(v) }
