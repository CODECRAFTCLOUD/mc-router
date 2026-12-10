package server

import (
	"bytes"
	"io"
	"math/rand"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tcpPair returns both ends of a loopback TCP connection.
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	dialed, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	other := <-accepted
	require.NotNil(t, other)
	t.Cleanup(func() {
		_ = dialed.Close()
		_ = other.Close()
	})
	return dialed, other
}

func seededBytes(n int) []byte {
	b := make([]byte, n)
	rand.New(rand.NewSource(42)).Read(b)
	return b
}

type relayResult struct {
	n   int64
	err error
}

func runRelay(r *relayDir) <-chan relayResult {
	out := make(chan relayResult, 1)
	go func() {
		n, err := r.Run()
		out <- relayResult{n, err}
	}()
	return out
}

func TestRelayCopiesBytesExactly(t *testing.T) {
	in, src := tcpPair(t)
	dst, out := tcpPair(t)
	data := seededBytes(64 << 20)

	done := runRelay(newRelayDir(src, dst))
	go func() {
		_, _ = in.Write(data)
		_ = in.Close()
	}()
	got := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(out)
		got <- b
	}()

	res := <-done
	require.NoError(t, res.err)
	assert.Equal(t, int64(len(data)), res.n)
	_ = dst.Close()
	assert.True(t, bytes.Equal(data, <-got), "relayed bytes differ")
}

func TestRelayPauseReturnsUnwrittenBytes(t *testing.T) {
	in, src := tcpPair(t)
	dst, out := tcpPair(t)
	data := seededBytes(32 << 20)

	r := newRelayDir(src, dst)
	done := runRelay(r)
	// nobody reads out, so the relay's writes block once the socket buffers fill
	go func() { _, _ = in.Write(data) }()
	time.Sleep(300 * time.Millisecond)

	pending, sawEOF := r.Pause()
	res := <-done
	assert.ErrorIs(t, res.err, errPaused)
	assert.False(t, sawEOF)
	require.NotEmpty(t, pending, "a blocked write must leave its tail as pending")

	written := make([]byte, res.n)
	_ = out.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := io.ReadFull(out, written)
	require.NoError(t, err)
	readByRelay := append(written, pending...)
	assert.True(t, bytes.Equal(data[:len(readByRelay)], readByRelay), "written plus pending must equal the bytes read, in order")
}

func TestRelayPauseAfterEOF(t *testing.T) {
	in, src := tcpPair(t)
	dst, _ := tcpPair(t)

	r := newRelayDir(src, dst)
	done := runRelay(r)
	_ = in.Close()
	res := <-done
	require.NoError(t, res.err)

	pending, sawEOF := r.Pause()
	assert.True(t, sawEOF)
	assert.Empty(t, pending)
}

// spyConn adds the methods io.Copy looks for (ReadFrom on the writer, WriteTo on
// the reader), which are the doors to splice(2). A relay that used io.Copy would
// call one of them; the relay's own loop must call neither.
type spyConn struct {
	net.Conn
	used *atomic.Bool
}

func (s spyConn) ReadFrom(r io.Reader) (int64, error) {
	s.used.Store(true)
	return io.Copy(s.Conn, r)
}

func (s spyConn) WriteTo(w io.Writer) (int64, error) {
	s.used.Store(true)
	return io.Copy(w, s.Conn)
}

func TestRelayDoesNotSplice(t *testing.T) {
	in, src := tcpPair(t)
	dst, out := tcpPair(t)
	var used atomic.Bool
	data := seededBytes(1 << 20)

	done := runRelay(newRelayDir(spyConn{src, &used}, spyConn{dst, &used}))
	go func() {
		_, _ = in.Write(data)
		_ = in.Close()
	}()
	got := make([]byte, len(data))
	_, err := io.ReadFull(out, got)
	require.NoError(t, err)
	require.NoError(t, (<-done).err)
	assert.False(t, used.Load(), "Run must copy through its own buffer, not ReaderFrom/WriterTo")
	assert.True(t, bytes.Equal(data, got))
}
