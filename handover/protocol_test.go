//go:build linux

package handover

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/itzg/mc-router/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func connPair(t *testing.T) (*Conn, *Conn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	a, err := NewConn(os.NewFile(uintptr(fds[0]), "a"))
	require.NoError(t, err)
	b, err := NewConn(os.NewFile(uintptr(fds[1]), "b"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return a, b
}

// names reads a socket's local and peer address through its fd.
func names(t *testing.T, f *os.File) string {
	t.Helper()
	rc, err := f.SyscallConn()
	require.NoError(t, err)
	var out string
	require.NoError(t, rc.Control(func(fd uintptr) {
		local, lerr := unix.Getsockname(int(fd))
		peer, _ := unix.Getpeername(int(fd))
		require.NoError(t, lerr)
		out = fmt.Sprintf("%v|%v", sockaddr(local), sockaddr(peer))
	}))
	return out
}

func sockaddr(sa unix.Sockaddr) string {
	if in, ok := sa.(*unix.SockaddrInet4); ok {
		return fmt.Sprintf("%v:%d", net.IP(in.Addr[:]), in.Port)
	}
	return fmt.Sprintf("%T", sa)
}

// tcpFiles returns n connected loopback sockets as files: front i talks to back i.
func tcpFiles(t *testing.T, n int) (fronts, backs []*os.File) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	for range n {
		c, err := net.Dial("tcp", ln.Addr().String())
		require.NoError(t, err)
		s, err := ln.Accept()
		require.NoError(t, err)
		cf, err := c.(*net.TCPConn).File()
		require.NoError(t, err)
		sf, err := s.(*net.TCPConn).File()
		require.NoError(t, err)
		_ = c.Close()
		_ = s.Close()
		fronts, backs = append(fronts, cf), append(backs, sf)
	}
	t.Cleanup(func() {
		for i := range fronts {
			_ = fronts[i].Close()
			_ = backs[i].Close()
		}
	})
	return fronts, backs
}

func TestHelloAgreesOnLowerVersion(t *testing.T) {
	a, b := connPair(t)
	ha, hb := Hello{Version: 2, MinVersion: 1, BinaryVersion: "v2"}, Hello{Version: 1, MinVersion: 1, BinaryVersion: "v1"}
	require.NoError(t, a.SendHello(ha))
	require.NoError(t, b.SendHello(hb))
	gotA, err := b.RecvHello()
	require.NoError(t, err)
	gotB, err := a.RecvHello()
	require.NoError(t, err)
	assert.Equal(t, ha, gotA)
	assert.Equal(t, hb, gotB)

	va, err := Agree(ha, gotB)
	require.NoError(t, err)
	vb, err := Agree(hb, gotA)
	require.NoError(t, err)
	assert.Equal(t, 1, va)
	assert.Equal(t, 1, vb)
}

func TestHelloRejectsIncompatible(t *testing.T) {
	newer, older := Hello{Version: 3, MinVersion: 3, BinaryVersion: "r3"}, Hello{Version: 1, MinVersion: 1, BinaryVersion: "r1"}
	for _, pair := range [][2]Hello{{newer, older}, {older, newer}} {
		_, err := Agree(pair[0], pair[1])
		require.Error(t, err)
		assert.Contains(t, err.Error(), "v3")
		assert.Contains(t, err.Error(), "v1")
	}
}

func TestSessionsRoundTrip(t *testing.T) {
	a, b := connPair(t)
	const n = 250
	fronts, backs := tcpFiles(t, n)
	batch := make([]server.PausedSession, n)
	for i := range batch {
		batch[i] = server.PausedSession{
			Facts: server.SessionFacts{
				ClientAddr: fmt.Sprintf("1.2.3.%d:40000", i%250), ServerAddress: "mc.example.com",
				BackendHostPort: "10.0.0.1:25565", PlayerName: fmt.Sprintf("p%d", i), Began: time.UnixMilli(int64(1000 + i)).UTC(),
				CleanupMetrics: true,
			},
			Front: fronts[i], Back: backs[i],
			PendC2B: bytes.Repeat([]byte{byte(i)}, i*100), PendB2C: bytes.Repeat([]byte{byte(i + 1)}, i),
		}
	}
	got := make(chan []server.PausedSession, 1)
	go func() {
		s, err := b.RecvSessions()
		assert.NoError(t, err)
		got <- s
	}()
	require.NoError(t, a.SendSessions(batch))
	assert.Equal(t, 3, a.sent, "at most 100 sessions a message")

	var recv []server.PausedSession
	select {
	case recv = <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("RecvSessions did not return")
	}
	require.Len(t, recv, n)
	for i, p := range recv {
		want := batch[i]
		assert.Equal(t, want.Facts, p.Facts, "session %d", i)
		assert.Equal(t, len(want.PendC2B), len(p.PendC2B), "session %d", i)
		assert.True(t, bytes.Equal(want.PendC2B, p.PendC2B), "session %d c2b", i)
		assert.True(t, bytes.Equal(want.PendB2C, p.PendB2C), "session %d b2c", i)
		require.NotSame(t, want.Front, p.Front)
		assert.Equal(t, names(t, want.Front), names(t, p.Front), "session %d front", i)
		assert.Equal(t, names(t, want.Back), names(t, p.Back), "session %d back", i)
		p.Close()
	}

	require.NoError(t, a.SendDone(Done{PauseStart: time.UnixMilli(42)}))
	kind, err := b.Next()
	require.NoError(t, err)
	assert.Equal(t, KindDone, kind)
	d, err := b.RecvDone()
	require.NoError(t, err)
	assert.True(t, d.PauseStart.Equal(time.UnixMilli(42)))
}

func TestNoFdSwallowedAcrossMessages(t *testing.T) {
	a, b := connPair(t)
	fronts, backs := tcpFiles(t, 2)
	// both messages are in the socket before the first read
	require.NoError(t, a.SendListeners([]*os.File{fronts[0], backs[0]}, []string{"game", "api"}))
	require.NoError(t, a.SendListeners([]*os.File{fronts[1], backs[1]}, []string{"game2", "api2"}))

	for i, want := range [][]string{{"game", "api"}, {"game2", "api2"}} {
		files, got, err := b.RecvListeners()
		require.NoError(t, err, "message %d", i)
		assert.Equal(t, want, got)
		require.Len(t, files, 2, "message %d", i)
		assert.Equal(t, names(t, fronts[i]), names(t, files[0]))
		assert.Equal(t, names(t, backs[i]), names(t, files[1]))
		for _, f := range files {
			_ = f.Close()
		}
	}
}

func TestHalfCloseFlagsCarried(t *testing.T) {
	a, b := connPair(t)
	fronts, backs := tcpFiles(t, 3)
	flags := [][2]bool{{true, false}, {false, true}, {false, false}}
	batch := make([]server.PausedSession, len(flags))
	for i, f := range flags {
		batch[i] = server.PausedSession{Front: fronts[i], Back: backs[i], EOFC2B: f[0], EOFB2C: f[1]}
	}
	require.NoError(t, a.SendSessions(batch))
	recv, err := b.RecvSessions()
	require.NoError(t, err)
	require.Len(t, recv, len(flags))
	for i, p := range recv {
		assert.Equal(t, flags[i], [2]bool{p.EOFC2B, p.EOFB2C}, "session %d", i)
		p.Close()
	}
}

func TestTakenRoundTrip(t *testing.T) {
	a, b := connPair(t)
	require.NoError(t, b.SendTaken(42))
	n, err := a.RecvTaken()
	require.NoError(t, err)
	assert.Equal(t, 42, n)

	require.NoError(t, b.SendDone(Done{}))
	_, err = a.RecvTaken()
	assert.Error(t, err, "a done is not a receipt")
}

func openFds(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	return len(ents)
}

// F2 review M9: a message Next peeked and nobody takes is dropped with its fds.
func TestDiscardClosesThePeekedFds(t *testing.T) {
	a, b := connPair(t)
	fronts, backs := tcpFiles(t, 1)
	require.NoError(t, a.SendListeners([]*os.File{fronts[0], backs[0]}, []string{"x", "y"}))
	before := openFds(t)
	kind, err := b.Next()
	require.NoError(t, err)
	require.Equal(t, KindListeners, kind)
	require.Equal(t, before+2, openFds(t), "the peeked message holds its 2 fds")
	b.Discard()
	assert.Equal(t, before, openFds(t), "Discard left the peeked fds open")

	require.NoError(t, a.SendReady())
	require.NoError(t, b.RecvReady(), "the next message reads normally after a Discard")
}
