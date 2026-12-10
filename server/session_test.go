package server

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"github.com/itzg/mc-router/mcproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sessHost = "mc.example.com"

// startEchoBackend serves a backend that echoes every byte back.
func startEchoBackend(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return ln.Addr().String()
}

type sessLab struct {
	c       *Connector
	addr    string
	backend string
}

// newSessLab runs a Connector with one static route to an echo backend.
func newSessLab(t *testing.T, metrics ConnectorMetrics) *sessLab {
	t.Helper()
	backend := startEchoBackend(t)
	routes := NewRoutes(t.Context())
	routes.CreateMapping(sessHost, backend, nil, nil, nil, "", "")
	c := NewConnector(t.Context(), routes, nil, metrics, false, false, nil, false)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go c.acceptConnections(ln, 0)
	return &sessLab{c: c, addr: ln.Addr().String(), backend: backend}
}

// joinBytes is a login handshake for sessHost plus a Login Start as name.
func joinBytes(name string) []byte {
	var b bytes.Buffer
	_ = writeTestPacket(&b, 0x00, func(w io.Writer) {
		_ = mcproto.WriteVarInt(w, 758)
		_ = mcproto.WriteString(w, sessHost)
		_, _ = w.Write([]byte{0x63, 0xdd})
		_ = mcproto.WriteVarInt(w, int32(mcproto.StateLogin))
	})
	_ = writeTestPacket(&b, 0x00, func(w io.Writer) { _ = mcproto.WriteString(w, name) })
	return b.Bytes()
}

func readExactly(t *testing.T, conn net.Conn, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := io.ReadFull(conn, got)
	require.NoError(t, err)
	require.True(t, bytes.Equal(want, got), "echo differs")
}

func echoes(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	_, err := conn.Write(payload)
	require.NoError(t, err)
	readExactly(t, conn, payload)
}

// join opens a session and returns once it is in the copy phase: the replayed
// handshake comes back from the echo backend only through the copy loop.
func (l *sessLab) join(t *testing.T, name string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", l.addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	hs := joinBytes(name)
	_, err = conn.Write(hs)
	require.NoError(t, err)
	readExactly(t, conn, hs)
	return conn
}

func TestStopAcceptingKeepsSessions(t *testing.T) {
	l := newSessLab(t, discardMetricsBuilder{}.BuildConnectorMetrics())
	a := l.join(t, "alice")
	b := l.join(t, "bob")

	l.c.StopAccepting()

	if conn, err := net.DialTimeout("tcp", l.addr, 500*time.Millisecond); err == nil {
		defer conn.Close()
		_, _ = conn.Write(joinBytes("carol"))
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, _ := conn.Read(make([]byte, 64))
		assert.Zero(t, n, "a connection after StopAccepting must not be served")
	}
	echoes(t, a, []byte("alice still copying"))
	echoes(t, b, []byte("bob still copying"))
	assert.Len(t, l.c.Sessions(), 2)
}

func TestLateSessionReported(t *testing.T) {
	l := newSessLab(t, discardMetricsBuilder{}.BuildConnectorMetrics())
	late := make(chan *Session, 2)
	l.c.OnCopyPhase(func(s *Session) { late <- s })
	l.join(t, "early")

	conn, err := net.Dial("tcp", l.addr)
	require.NoError(t, err)
	defer conn.Close()
	hs := joinBytes("dave")
	_, err = conn.Write(hs[:5])
	require.NoError(t, err)
	require.Eventually(t, func() bool { return l.c.WaitHandshakes(0) == 1 }, 2*time.Second, 10*time.Millisecond)

	l.c.StopAccepting()
	_, err = conn.Write(hs[5:])
	require.NoError(t, err)

	select {
	case s := <-late:
		assert.Equal(t, "dave", s.Facts.PlayerName)
	case <-time.After(5 * time.Second):
		t.Fatal("OnCopyPhase did not fire for the late session")
	}
	readExactly(t, conn, hs)
	assert.Empty(t, late, "a session in the copy phase before StopAccepting is not late")
}

func TestWaitHandshakesTimesOut(t *testing.T) {
	l := newSessLab(t, discardMetricsBuilder{}.BuildConnectorMetrics())
	l.join(t, "copying") // past the clean point: not counted

	conn, err := net.Dial("tcp", l.addr)
	require.NoError(t, err)
	defer conn.Close()
	require.Eventually(t, func() bool { return l.c.WaitHandshakes(0) == 1 }, 2*time.Second, 10*time.Millisecond)

	start := time.Now()
	assert.Equal(t, 1, l.c.WaitHandshakes(200*time.Millisecond))
	assert.GreaterOrEqual(t, time.Since(start), 200*time.Millisecond)
}
