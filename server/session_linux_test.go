//go:build linux

package server

// Pausing hands a session's fds over as *os.File duplicates, which only works where
// sockets are fds (Linux, as in prod).

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPauseAllThenAdoptInSameProcess(t *testing.T) {
	l := newSessLab(t, discardMetricsBuilder{}.BuildConnectorMetrics())
	a := l.join(t, "alice")
	b := l.join(t, "bob")
	c2 := NewConnector(t.Context(), l.c.routes, nil, discardMetricsBuilder{}.BuildConnectorMetrics(), false, false, nil, false)

	// a writes more than every socket buffer holds and does not read yet, so both of
	// its copy loops are blocked in a write when the pause lands
	data := seededBytes(32 << 20)
	go func() { _, _ = a.Write(data) }()
	time.Sleep(300 * time.Millisecond)

	paused := l.c.PauseAll()
	require.Len(t, paused, 2)
	pending := 0
	for _, p := range paused {
		pending += len(p.PendC2B) + len(p.PendB2C)
		require.NoError(t, c2.AdoptSession(p))
		p.Close()
	}
	require.NotZero(t, pending, "the pause cut no write; the test does not cover pending bytes")

	got := make([]byte, len(data))
	_ = a.SetReadDeadline(time.Now().Add(20 * time.Second))
	_, err := io.ReadFull(a, got)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(data, got), "echo through the handover differs")
	echoes(t, b, []byte("bob after the handover"))
	assert.Eventually(t, func() bool { return len(l.c.Sessions()) == 0 }, 2*time.Second, 10*time.Millisecond)
	assert.Len(t, c2.Sessions(), 2)
}

// gaugeSpy records every active-connection gauge value that went below zero.
type gaugeSpy struct {
	ConnectorMetrics
	mu       sync.Mutex
	negative []string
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
	if value < 0 {
		g.mu.Lock()
		g.negative = append(g.negative, fmt.Sprintf("%s=%d", serverAddress, value))
		g.mu.Unlock()
	}
	g.ConnectorMetrics.SetServerActiveConnections(serverAddress, value)
}

func TestGaugesAfterAdoptAndClose(t *testing.T) {
	l := newSessLab(t, discardMetricsBuilder{}.BuildConnectorMetrics())
	var clients []net.Conn
	for _, name := range []string{"p1", "p2", "p3"} {
		clients = append(clients, l.join(t, name))
	}
	spy := &gaugeSpy{ConnectorMetrics: discardMetricsBuilder{}.BuildConnectorMetrics()}
	c2 := NewConnector(t.Context(), l.c.routes, nil, spy, false, false, nil, false)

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

func TestInheritedListenerKeepsProxyProtocol(t *testing.T) {
	backend := startEchoBackend(t)
	routes := NewRoutes(t.Context())
	routes.CreateMapping(sessHost, backend, nil, nil, nil, "", "")
	trusted := parseTrustedProxyNets([]string{"127.0.0.0/8"})
	newConnector := func() *Connector {
		c := NewConnector(t.Context(), routes, nil, discardMetricsBuilder{}.BuildConnectorMetrics(), false, false, nil, false)
		c.UseReceiveProxyProto(trusted)
		return c
	}

	c1 := newConnector()
	ln1, err := c1.createListener("127.0.0.1:0")
	require.NoError(t, err)
	go c1.acceptConnections(ln1, 0)
	var f *os.File
	require.Eventually(t, func() bool { f, err = c1.ListenerFile(); return err == nil }, 2*time.Second, 10*time.Millisecond)

	c2 := newConnector()
	c2.UseInheritedListener(f)
	ln2, err := c2.createListener("127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln2.Close() })
	require.IsType(t, &proxyproto.Listener{}, ln2)
	assert.Equal(t, ln1.Addr().String(), ln2.Addr().String())

	c1.StopAccepting()
	go c2.acceptConnections(ln2, 0)

	conn, err := net.Dial("tcp", ln2.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	_, err = fmt.Fprintf(conn, "PROXY TCP4 1.2.3.4 10.0.0.1 40000 25565\r\n")
	require.NoError(t, err)
	hs := joinBytes("erin")
	_, err = conn.Write(hs)
	require.NoError(t, err)
	readExactly(t, conn, hs)

	sessions := c2.Sessions()
	require.Len(t, sessions, 1)
	assert.Equal(t, "1.2.3.4:40000", sessions[0].Facts.ClientAddr)
}
