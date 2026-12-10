//go:build linux

package server

// Stop and resume of the accept loop, as the handover driver uses them (F1 re-review
// N1, N2 and the test-strength note). Linux only: the kept copy is an fd dup.

import (
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStopRightAfterResumeKeepsTheSocket(t *testing.T) {
	l := newSessLabWith(t, discardMetricsBuilder{}.BuildConnectorMetrics(), true)
	a := l.join(t, "alice")

	// back to back: each stop lands right after the previous resume, before its
	// accept loop's goroutine has run
	for i := range 40 {
		require.NoError(t, l.c.StopAccepting(), "stop %d", i)
		require.NoError(t, l.c.ResumeAccepting(), "resume %d", i)
	}
	l.join(t, "bob")
	echoes(t, a, []byte("alice untouched"))
}

// noFdListener hides the socket, so no dup of it can be kept.
type noFdListener struct{ net.Listener }

func TestStopAcceptingWithoutADupKeepsAccepting(t *testing.T) {
	l := &sessLab{backend: startEchoBackend(t, false)}
	l.c = l.newConnector(t, discardMetricsBuilder{}.BuildConnectorMetrics())
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	l.addr = raw.Addr().String()
	go l.c.acceptConnections(noFdListener{raw}, 0)
	l.join(t, "alice")

	require.Error(t, l.c.StopAccepting())
	assert.False(t, l.c.isStopped())
	l.join(t, "bob") // served byte-exact: join reads the replayed handshake back
}

func TestFailedResumeKeepsItsDup(t *testing.T) {
	c := NewConnector(t.Context(), NewRoutes(t.Context()), nil, discardMetricsBuilder{}.BuildConnectorMetrics(), false, false, nil, false)
	r, w, err := os.Pipe() // not a socket: net.FileListener refuses it
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
	c.stopped, c.keptListener = true, r

	first := c.ResumeAccepting()
	require.Error(t, first)
	assert.Same(t, r, c.keptListener, "the dup is kept for another try")
	_, err = r.Stat()
	assert.NoError(t, err, "the kept dup is still open")
	second := c.ResumeAccepting()
	require.Error(t, second)
	assert.Equal(t, first.Error(), second.Error(), "the second try still has the dup")
	assert.True(t, c.isStopped())
}

func TestListenerFileAfterStopServesAChild(t *testing.T) {
	l := newSessLabWith(t, discardMetricsBuilder{}.BuildConnectorMetrics(), true)
	l.join(t, "alice")
	require.NoError(t, l.c.StopAccepting())

	f, err := l.c.ListenerFile() // from the kept dup
	require.NoError(t, err)
	c2 := l.newConnector(t, discardMetricsBuilder{}.BuildConnectorMetrics())
	c2.UseInheritedListener(f)
	ln2, err := c2.createListener("127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln2.Close() })
	go c2.acceptConnections(ln2, 0)

	l.join(t, "erin")
	sessions := c2.sessionList()
	require.Len(t, sessions, 1)
	assert.Equal(t, "1.2.3.4:40000", sessions[0].Facts.ClientAddr)
}

// queueJoin dials while nobody accepts and sends the whole join; the kernel queues it.
func queueJoin(t *testing.T, l *sessLab, name string) (net.Conn, []byte) {
	t.Helper()
	conn := l.dial(t)
	hs := joinBytes(name)
	_, err := conn.Write(hs)
	require.NoError(t, err)
	time.Sleep(500 * time.Millisecond)
	return conn, hs
}

func TestQueuedJoinServedAfterResume(t *testing.T) {
	l := newSessLabWith(t, discardMetricsBuilder{}.BuildConnectorMetrics(), true)
	l.join(t, "alice")
	require.NoError(t, l.c.StopAccepting())
	conn, hs := queueJoin(t, l, "carol")

	require.NoError(t, l.c.ResumeAccepting())
	readExactly(t, conn, hs)
	echoes(t, conn, []byte("carol after the resume"))
}

func TestQueuedJoinServedByChild(t *testing.T) {
	l := newSessLabWith(t, discardMetricsBuilder{}.BuildConnectorMetrics(), true)
	l.join(t, "alice") // the accept loop is registered
	f, err := l.c.ListenerFile()
	require.NoError(t, err)
	require.NoError(t, l.c.StopAccepting())
	conn, hs := queueJoin(t, l, "carol")

	c2 := l.newConnector(t, discardMetricsBuilder{}.BuildConnectorMetrics())
	c2.UseInheritedListener(f)
	ln2, err := c2.createListener("127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln2.Close() })
	go c2.acceptConnections(ln2, 0)

	readExactly(t, conn, hs)
	echoes(t, conn, []byte("carol in the child"))
	require.Len(t, c2.sessionList(), 1)
}
