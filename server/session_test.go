package server

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/itzg/mc-router/mcproto"
	"github.com/pires/go-proxyproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sessHost = "mc.example.com"

// startEchoBackend serves a backend that echoes every byte back. proxied strips the
// PROXY header the router sends with --use-proxy-protocol, as the pod's mmproxy does.
func startEchoBackend(t *testing.T, proxied bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	if proxied {
		ln = &proxyproto.Listener{Listener: ln}
	}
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
	proxy   bool // the prod shape: PROXY header in from the relay and out to the backend
}

// newSessLab runs a Connector with one static route to an echo backend.
func newSessLab(t *testing.T, metrics ConnectorMetrics) *sessLab {
	return newSessLabWith(t, metrics, false)
}

func newSessLabWith(t *testing.T, metrics ConnectorMetrics, proxy bool) *sessLab {
	t.Helper()
	l := &sessLab{backend: startEchoBackend(t, proxy), proxy: proxy}
	l.c = l.newConnector(t, metrics)
	ln, err := l.c.createListener("127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go l.c.acceptConnections(ln, 0)
	l.addr = ln.Addr().String()
	return l
}

// newConnector builds a Connector configured like l's, with no listener.
func (l *sessLab) newConnector(t *testing.T, metrics ConnectorMetrics) *Connector {
	routes := NewRoutes(t.Context())
	routes.CreateMapping(sessHost, l.backend, nil, nil, nil, "", "")
	c := NewConnector(t.Context(), routes, nil, metrics, l.proxy, false, nil, false)
	if l.proxy {
		c.UseReceiveProxyProto(parseTrustedProxyNets([]string{"127.0.0.0/8"}))
	}
	return c
}

// dial opens a client connection, sending the relay's PROXY header in proxy mode.
func (l *sessLab) dial(t *testing.T) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", l.addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	if l.proxy {
		_, err = fmt.Fprintf(conn, "PROXY TCP4 1.2.3.4 10.0.0.1 40000 25565\r\n")
		require.NoError(t, err)
	}
	return conn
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
	conn := l.dial(t)
	hs := joinBytes(name)
	_, err := conn.Write(hs)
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
	assert.Len(t, l.c.sessionList(), 2)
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

func TestWaitHandshakesWaitsForLateHook(t *testing.T) {
	l := newSessLab(t, discardMetricsBuilder{}.BuildConnectorMetrics())
	entered, release := make(chan struct{}), make(chan struct{})
	l.c.OnCopyPhase(func(*Session) {
		close(entered)
		<-release
	})

	conn := l.dial(t)
	hs := joinBytes("frank")
	_, err := conn.Write(hs[:5])
	require.NoError(t, err)
	require.Eventually(t, func() bool { return l.c.WaitHandshakes(0) == 1 }, 2*time.Second, 10*time.Millisecond)
	l.c.StopAccepting()
	_, err = conn.Write(hs[5:])
	require.NoError(t, err)

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("OnCopyPhase did not fire")
	}
	assert.Equal(t, 1, l.c.WaitHandshakes(200*time.Millisecond), "a session is not done until its late hook has run")
	close(release)
	assert.Equal(t, 0, l.c.WaitHandshakes(2*time.Second))
}
