package server

import (
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"
)

var errPaused = errors.New("relay paused")

// relayDir copies one direction of a session, src to dst, through its own buffer.
// It never uses io.Copy: on Linux that splices through a kernel pipe, and a write cut
// by a deadline then loses the bytes held in the pipe. Here every byte read but not
// written stays in pending, so a pause can hand it to the next owner (spec A4).
type relayDir struct {
	src, dst net.Conn
	// pending is written before reading when Run starts (an adopted session's tail),
	// and holds what a pause cut from a write when Run returns errPaused.
	pending []byte
	// sawEOF: src reached EOF. Set before Run means the direction had already ended.
	sawEOF  bool
	err     error        // what Run returned; read only after done is closed
	written atomic.Int64 // bytes written to dst so far, across Run's calls
	paused  atomic.Bool
	done    chan struct{}
	// observe, when set, sees every read before it is written and reports after
	// the write; its eof sees the read error that ends the direction (not a
	// pause: the session goes on elsewhere).
	observe *loginReplyObserver
}

func newRelayDir(src, dst net.Conn) *relayDir {
	return &relayDir{src: src, dst: dst, done: make(chan struct{})}
}

// Run copies until src reaches EOF (nil error), an error, or a pause (errPaused).
// n counts the bytes written to dst.
func (r *relayDir) Run() (n int64, err error) {
	defer func() {
		r.err = err
		close(r.done)
	}()
	if pend := r.pending; len(pend) > 0 {
		r.pending = nil
		if n, err = r.write(pend, n); err != nil {
			return n, err
		}
	}
	if r.sawEOF {
		return n, nil
	}
	buf := make([]byte, 32<<10)
	for {
		m, rerr := r.src.Read(buf)
		if m > 0 {
			if r.observe != nil {
				r.observe.feed(buf[:m])
			}
			n, err = r.write(buf[:m], n)
			if r.observe != nil {
				r.observe.flush() // after the write, failed or not
			}
			if err != nil {
				return n, err
			}
		}
		if rerr != nil {
			paused := r.paused.Load() && errors.Is(rerr, os.ErrDeadlineExceeded)
			if r.observe != nil && !paused {
				r.observe.eof()
			}
			switch {
			case errors.Is(rerr, io.EOF):
				r.sawEOF = true
				return n, nil
			case paused:
				return n, errPaused
			default:
				return n, rerr
			}
		}
	}
}

func (r *relayDir) write(b []byte, n int64) (int64, error) {
	m, err := r.dst.Write(b)
	n += int64(m)
	r.written.Add(int64(m))
	if err != nil && r.paused.Load() && errors.Is(err, os.ErrDeadlineExceeded) {
		r.pending = append([]byte(nil), b[m:]...)
		return n, errPaused
	}
	return n, err
}

// Pause stops Run with a past read deadline on src and a past write deadline on dst,
// waits for it to return, and gives back the bytes it read but did not write. Run must
// be running or have returned. Call it once.
func (r *relayDir) Pause() (pending []byte, sawEOF bool) {
	r.paused.Store(true)
	past := time.Unix(1, 0)
	_ = r.src.SetReadDeadline(past)
	_ = r.dst.SetWriteDeadline(past)
	<-r.done
	return r.pending, r.sawEOF
}
