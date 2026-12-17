//go:build linux

package server

// Pausing hands a session's fds over as *os.File duplicates, which only works where
// sockets are fds (Linux, as in prod).

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pauseUnderLoad has conn write 32 MiB without reading, more than every socket buffer
// holds, so both copy loops are blocked in a write when PauseAll lands. It adopts
// every paused session into to and returns the pending byte total.
func pauseUnderLoad(t *testing.T, from, to *Connector, conn net.Conn, data []byte, want int) int {
	t.Helper()
	go func() { _, _ = conn.Write(data) }()
	time.Sleep(300 * time.Millisecond)

	paused := from.PauseAll()
	require.Len(t, paused, want)
	pending := 0
	for _, p := range paused {
		pending += len(p.PendC2B) + len(p.PendB2C)
		require.NoError(t, to.AdoptSession(p))
		p.Close()
	}
	return pending
}

func readAll(t *testing.T, conn net.Conn, data []byte) {
	t.Helper()
	got := make([]byte, len(data))
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	_, err := io.ReadFull(conn, got)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(data, got), "echo through the handover differs")
}

func TestPauseAllThenAdoptInSameProcess(t *testing.T) {
	l := newSessLab(t, discardMetricsBuilder{}.BuildConnectorMetrics())
	a := l.join(t, "alice")
	b := l.join(t, "bob")
	c2 := l.newConnector(t, discardMetricsBuilder{}.BuildConnectorMetrics())

	data := seededBytes(32 << 20)
	pending := pauseUnderLoad(t, l.c, c2, a, data, 2)
	require.NotZero(t, pending, "the pause cut no write; the test does not cover pending bytes")

	readAll(t, a, data)
	echoes(t, b, []byte("bob after the handover"))
	assert.Eventually(t, func() bool { return len(l.c.sessionList()) == 0 }, 2*time.Second, 10*time.Millisecond)
	assert.Len(t, c2.sessionList(), 2)
}

func TestPauseBehindProxyFront(t *testing.T) {
	l := newSessLabWith(t, discardMetricsBuilder{}.BuildConnectorMetrics(), true)
	a := l.join(t, "alice")
	sessions := l.c.sessionList()
	require.Len(t, sessions, 1)
	require.IsType(t, &proxyproto.Conn{}, sessions[0].Front, "prod sessions have a PROXY front")
	c2 := l.newConnector(t, discardMetricsBuilder{}.BuildConnectorMetrics())

	data := seededBytes(32 << 20)
	require.NotZero(t, pauseUnderLoad(t, l.c, c2, a, data, 1))

	readAll(t, a, data)
	adopted := c2.sessionList()
	require.Len(t, adopted, 1)
	assert.Equal(t, "1.2.3.4:40000", adopted[0].Facts.ClientAddr)
}

// gaugeSpy records every active-connection gauge value that went below zero, and
// the last value per server.
type gaugeSpy struct {
	ConnectorMetrics
	mu       sync.Mutex
	negative []string
	last     map[string]int
}

func (g *gaugeSpy) SetActiveConnections(count int32) {
	if count < 0 {
		g.mu.Lock()
		g.negative = append(g.negative, fmt.Sprintf("total=%d", count))
		g.mu.Unlock()
	}
	g.ConnectorMetrics.SetActiveConnections(count)
}

func (g *gaugeSpy) SetServerActiveConnections(serverAddress string, value int) {
	g.mu.Lock()
	if value < 0 {
		g.negative = append(g.negative, fmt.Sprintf("%s=%d", serverAddress, value))
	}
	if g.last == nil {
		g.last = map[string]int{}
	}
	g.last[serverAddress] = value
	g.mu.Unlock()
	g.ConnectorMetrics.SetServerActiveConnections(serverAddress, value)
}

func (g *gaugeSpy) lastValue(serverAddress string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.last[serverAddress]
}

func TestGaugesAfterAdoptAndClose(t *testing.T) {
	l := newSessLab(t, discardMetricsBuilder{}.BuildConnectorMetrics())
	var clients []net.Conn
	for _, name := range []string{"p1", "p2", "p3"} {
		clients = append(clients, l.join(t, name))
	}
	spy := &gaugeSpy{ConnectorMetrics: discardMetricsBuilder{}.BuildConnectorMetrics()}
	c2 := l.newConnector(t, spy)

	for _, p := range l.c.PauseAll() {
		require.NoError(t, c2.AdoptSession(p))
		p.Close()
	}
	assert.Equal(t, int32(3), atomic.LoadInt32(&c2.totalActiveConnections))
	assert.Equal(t, 3, c2.activeConnections.GetCount(l.backend))
	// the old process stops counting what it handed over, so WaitForConnections returns
	assert.Eventually(t, func() bool { return atomic.LoadInt32(&l.c.totalActiveConnections) == 0 }, 2*time.Second, 10*time.Millisecond)

	for _, conn := range clients {
		_ = conn.Close()
	}
	require.Eventually(t, func() bool { return atomic.LoadInt32(&c2.totalActiveConnections) == 0 }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, 0, c2.activeConnections.GetCount(l.backend))
	spy.mu.Lock()
	defer spy.mu.Unlock()
	assert.Empty(t, spy.negative, "an active-connection gauge went below zero")
}

func TestAdoptBackIntoSameConnector(t *testing.T) {
	spy := &gaugeSpy{ConnectorMetrics: discardMetricsBuilder{}.BuildConnectorMetrics()}
	l := newSessLab(t, spy)
	a := l.join(t, "p1")
	l.join(t, "p2")

	// a failed send: the old process takes its own sessions back
	for _, p := range l.c.PauseAll() {
		require.NoError(t, l.c.AdoptSession(p))
		p.Close()
	}
	require.Eventually(t, func() bool { return len(l.c.sessionList()) == 2 && atomic.LoadInt32(&l.c.totalActiveConnections) == 2 }, 2*time.Second, 10*time.Millisecond)
	assert.Equal(t, 2, l.c.activeConnections.GetCount(l.backend))
	assert.Equal(t, 2, spy.lastValue(sessHost))
	echoes(t, a, []byte("p1 after taking it back"))
}

// TestFinalSweepCatchesLateSession is the reviewer's probe (d): the hook is set too
// late to fire, so the final PauseAll after WaitHandshakes must catch the session.
func TestFinalSweepCatchesLateSession(t *testing.T) {
	l := newSessLab(t, discardMetricsBuilder{}.BuildConnectorMetrics())
	conn := l.dial(t)
	hs := joinBytes("gina")
	_, err := conn.Write(hs[:5])
	require.NoError(t, err)
	require.Eventually(t, func() bool { return l.c.WaitHandshakes(0) == 1 }, 2*time.Second, 10*time.Millisecond)

	l.c.StopAccepting()
	assert.Empty(t, l.c.PauseAll(), "main batch")
	_, err = conn.Write(hs[5:])
	require.NoError(t, err)
	readExactly(t, conn, hs)
	fired := make(chan struct{}, 1)
	l.c.OnCopyPhase(func(*Session) { fired <- struct{}{} })

	require.Equal(t, 0, l.c.WaitHandshakes(5*time.Second))
	swept := l.c.PauseAll()
	require.Len(t, swept, 1, "the final sweep must take the session the hook missed")
	assert.Equal(t, "gina", swept[0].Facts.PlayerName)
	assert.Empty(t, l.c.PauseAll(), "a repeated sweep skips paused sessions")
	assert.Empty(t, fired)
	for _, p := range swept {
		p.Close()
	}
}

// TestInheritedListenerKeepsProxyProtocol takes the listener dup while the first
// Connector still accepts, then stops it: the socket lives on through the dup.
func TestInheritedListenerKeepsProxyProtocol(t *testing.T) {
	l := newSessLabWith(t, discardMetricsBuilder{}.BuildConnectorMetrics(), true)
	var f *os.File
	var err error
	require.Eventually(t, func() bool { f, err = l.c.ListenerFile(); return err == nil }, 2*time.Second, 10*time.Millisecond)
	l.c.StopAccepting()

	c2 := l.newConnector(t, discardMetricsBuilder{}.BuildConnectorMetrics())
	c2.UseInheritedListener(f)
	ln2, err := c2.createListener("127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln2.Close() })
	require.IsType(t, &proxyproto.Listener{}, ln2)
	assert.Equal(t, l.addr, ln2.Addr().String())
	go c2.acceptConnections(ln2, 0)

	l.join(t, "erin")
	sessions := c2.sessionList()
	require.Len(t, sessions, 1)
	assert.Equal(t, "1.2.3.4:40000", sessions[0].Facts.ClientAddr)
	assert.Empty(t, l.c.sessionList())
}

func TestStopThenResumeAccepting(t *testing.T) {
	l := newSessLabWith(t, discardMetricsBuilder{}.BuildConnectorMetrics(), true)
	a := l.join(t, "alice")

	l.c.StopAccepting()
	// the kernel still queues it (the socket lives on in the kept dup); no one accepts
	if conn, err := net.DialTimeout("tcp", l.addr, 500*time.Millisecond); err == nil {
		_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, _ := conn.Read(make([]byte, 64))
		assert.Zero(t, n, "nothing serves while stopped")
		_ = conn.Close()
	}

	require.NoError(t, l.c.ResumeAccepting())
	l.join(t, "bob")
	echoes(t, a, []byte("alice untouched"))
	sessions := l.c.sessionList()
	require.Len(t, sessions, 2)
	for _, s := range sessions {
		assert.Equal(t, "1.2.3.4:40000", s.Facts.ClientAddr, "the resumed listener keeps the PROXY wrapper")
	}
}

// failingConn fails every Read, like a socket reset by the peer.
type failingConn struct {
	net.Conn
	err error
}

func (f failingConn) Read([]byte) (int, error) { return 0, f.err }

// SyscallConn keeps the socket reachable, so the fd dup succeeds as in prod.
func (f failingConn) SyscallConn() (syscall.RawConn, error) {
	return f.Conn.(syscall.Conn).SyscallConn()
}

type relayErrSpy struct {
	ConnectorMetrics
	relay atomic.Int32
}

func (e *relayErrSpy) IncrementErrors(errorType string) {
	if errorType == "relay" {
		e.relay.Add(1)
	}
	e.ConnectorMetrics.IncrementErrors(errorType)
}

// Linux only: elsewhere the fd dup fails first, so the test would pass for that reason.
func TestPauseSkipsDirectionEndedWithError(t *testing.T) {
	spy := &relayErrSpy{ConnectorMetrics: discardMetricsBuilder{}.BuildConnectorMetrics()}
	c := NewConnector(t.Context(), NewRoutes(t.Context()), nil, spy, false, false, nil, false)
	client, front := tcpPair(t)
	back, _ := tcpPair(t)
	reset := errors.New("connection reset by peer")
	s := newSession(SessionFacts{}, failingConn{front, reset}, back, client.LocalAddr(), nil, nil)

	// PauseAll claimed the session in the window before the pump saw the error
	s.state = sessionPausing
	handedOver := make(chan bool, 1)
	go func() { handedOver <- c.pumpConnections(s, nil) }()
	<-s.c2b.done

	_, ok := pauseSession(s)
	assert.False(t, ok, "a session with a direction that failed must not be handed over")
	assert.False(t, <-handedOver)
	assert.Equal(t, int32(1), spy.relay.Load(), "the relay error is recorded in this process")
}

// Review focus 3: a lobby session that reached the game before a handover is
// never written as a failure after it, and the facts carry the lobby fields.
func TestAdoptedLobbySessionKeepsReached(t *testing.T) {
	l := newLobbyLab(t, lobbyLabOpts{bot: botLabOpts{asleep: true}})
	l.waitingH.next.Store(true)
	l.waiting.extra.Store(128 << 10)
	l.waiting.hold = make(chan struct{})

	conn := l.dialAs(t, botSrc, intentJoin, "steve")
	require.Equal(t, waitingHi, reply(conn))
	got := make(chan int64, 1)
	go func() {
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, _ := io.Copy(io.Discard, conn)
		got <- n
	}()
	require.Eventually(t, func() bool {
		s := l.c.sessionList()
		return len(s) == 1 && s[0].b2c.written.Load() >= 128<<10
	}, 5*time.Second, 10*time.Millisecond, "the client got the lobby's 128 KB")

	paused := l.c.PauseAll()
	require.Len(t, paused, 1)
	f := paused[0].Facts
	assert.Equal(t, "waiting", f.Lobby)
	assert.Equal(t, botID, f.LobbyServerID)
	assert.Equal(t, pkOf("steve"), f.LobbyKey)
	assert.True(t, f.LobbyReached, "the pause writes reached into the facts")
	assert.False(t, f.LobbyExempt)
	require.NoError(t, l.c.AdoptSession(paused[0]))
	paused[0].Close()

	close(l.waiting.hold) // 0 further bytes, then the lobby closes
	l.assertNoFailure(t, "steve")
	assert.Equal(t, int32(0), l.waitingH.checks.Load())

	t.Run("the facts JSON round-trips the lobby fields", func(t *testing.T) {
		in := SessionFacts{ServerAddress: "lobby:waiting", Lobby: "waiting", LobbyServerID: "abc",
			LobbyKey: "j:1.2.3.4:steve", LobbyReached: true, LobbyExempt: true}
		b, err := json.Marshal(in)
		require.NoError(t, err)
		var out SessionFacts
		require.NoError(t, json.Unmarshal(b, &out))
		assert.Equal(t, in, out)
	})

	t.Run("an old process's facts have no lobby", func(t *testing.T) {
		var out SessionFacts
		require.NoError(t, json.Unmarshal([]byte(`{"clientAddr":"1.2.3.4:1","serverAddress":"mc.example.com",
			"resolvedHost":"mc.example.com","backendHostPort":"10.0.0.5:25565","began":"2026-12-18T00:00:00Z",
			"cleanupMetrics":true,"cleanupCheckScaleDown":false}`), &out))
		assert.Equal(t, "", out.Lobby)
		assert.False(t, out.LobbyReached)
	})
}
