package server

import (
	"bytes"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/itzg/mc-router/botguard"
	"github.com/itzg/mc-router/mcproto"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// encryptionRequest is the start of a real online-mode answer to Login Start
// (Paper 26.3 in the lab record): the frame is cut, which the router never checks.
var encryptionRequest = []byte{0xac, 0x01, 0x01, 0x00, 0xa2, 0x01, 0x30, 0x81, 0x9f, 0x30, 0x0d, 0x06}

// readN reads exactly n bytes from conn.
func readN(t *testing.T, conn net.Conn, n int) []byte {
	t.Helper()
	got := make([]byte, n)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := io.ReadFull(conn, got)
	require.NoError(t, err)
	return got
}

// closeAndWait closes conn and waits for the router to end its session.
func (l *botLab) closeAndWait(t *testing.T, conn net.Conn) {
	t.Helper()
	require.NoError(t, conn.Close())
	require.Eventually(t, func() bool { return atomic.LoadInt32(&l.c.totalActiveConnections) == 0 },
		3*time.Second, 10*time.Millisecond, "the session ended")
}

func (l *botLab) modeKeys() []string {
	var ks []string
	for _, k := range l.mr.Keys() {
		if strings.HasPrefix(k, "mode:") {
			ks = append(ks, k)
		}
	}
	return ks
}

func TestLoginSessionLearnsOnlineMode(t *testing.T) {
	l := newBotLab(t, botLabOpts{reply: encryptionRequest})
	conn := l.dial(t, botSrc, intentJoin)
	assert.Equal(t, encryptionRequest, readN(t, conn, len(encryptionRequest)), "the client gets the backend's bytes as they are")

	require.Eventually(t, func() bool { v, _ := l.mr.Get("mode:" + botID); return v == "online" },
		2*time.Second, 10*time.Millisecond, "mode:<id> written")
	assert.Equal(t, botguard.JavaOffline, l.guard.ProfileOf(botID), "online reaches memory only from a poll")
	require.NoError(t, l.guard.Reload(t.Context())) // a poll
	assert.Equal(t, botguard.JavaOnline, l.guard.ProfileOf(botID))
	assert.Equal(t, 1.0, testutil.ToFloat64(l.m.ModeVerdicts.WithLabelValues("online")))

	_, err := conn.Write([]byte("more from the client"))
	require.NoError(t, err)
	l.closeAndWait(t, conn)
	assert.Equal(t, 1, testutil.CollectAndCount(l.m.ModeVerdicts), "one verdict per session")
}

func TestLoginSessionWithoutModeCountsNone(t *testing.T) {
	l := newBotLab(t, botLabOpts{}) // the backend answers with a login Disconnect
	conn := l.dial(t, botSrc, intentJoin)
	assert.Equal(t, backendHi, reply(conn))
	l.closeAndWait(t, conn)
	require.Eventually(t, func() bool { return testutil.ToFloat64(l.m.ModeVerdicts.WithLabelValues("none")) == 1 },
		2*time.Second, 10*time.Millisecond)
	assert.Empty(t, l.modeKeys())
}

// Review Focus 1: a status pong has id 0x01, the same as Encryption Request.
func TestStatusSessionIsNeverObserved(t *testing.T) {
	var answer bytes.Buffer
	require.NoError(t, writeTestPacket(&answer, 0x00, func(w io.Writer) { _ = mcproto.WriteString(w, `{"description":"hi"}`) }))
	require.NoError(t, writeTestPacket(&answer, 0x01, func(w io.Writer) { _, _ = w.Write(make([]byte, 8)) }))
	l := newBotLab(t, botLabOpts{reply: answer.Bytes()})

	conn := l.dial(t, botSrc, intentPing)
	assert.Equal(t, answer.Bytes(), readN(t, conn, answer.Len()))
	l.closeAndWait(t, conn)
	require.NoError(t, l.guard.Reload(t.Context()))
	assert.Equal(t, botguard.JavaOffline, l.guard.ProfileOf(botID))
	assert.Equal(t, 0, testutil.CollectAndCount(l.m.ModeVerdicts))
	assert.Empty(t, l.modeKeys())
}

func TestRouteWithoutBotGuardIsNotObserved(t *testing.T) {
	l := newBotLab(t, botLabOpts{target: NewK8sScalingTarget("game", "velocity"), reply: encryptionRequest})
	conn := l.dial(t, botSrc, intentJoin)
	assert.Equal(t, encryptionRequest, readN(t, conn, len(encryptionRequest)))
	l.closeAndWait(t, conn)
	assert.Equal(t, 0, testutil.CollectAndCount(l.m.ModeVerdicts))
	assert.Empty(t, l.modeKeys())
}
