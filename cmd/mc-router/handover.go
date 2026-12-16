//go:build linux

package main

// In-place handover (zero-drop roll, spec A2-A6). On SIGUSR2 this process starts
// --handover-next with --adopt-fd 3, gives it the listeners and every session in the
// copy phase over the socket on fd 3, and exits; the pod and its sockets stay up.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/itzg/mc-router/handover"
	"github.com/itzg/mc-router/server"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

var handoverSignals = []os.Signal{syscall.SIGUSR2}

// testHook, set only by tests, runs at the named steps of runHandover (F2 review I3).
var testHook func(step string, h *handoverOut)

const (
	readyTimeout = 60 * time.Second
	// handshakeTail bounds how long the old process finishes the handshakes it holds:
	// the wake hold's 60 s plus the 5 s handshake timeout.
	handshakeTail   = 65 * time.Second
	ackTimeout      = 10 * time.Second
	storeTimeout    = 5 * time.Second
	sessionsPerSend = 100 // one protocol message, so a failed send delivered none of them
)

func ourHello() handover.Hello {
	return handover.Hello{Version: handover.ProtocolVersion, MinVersion: handover.MinProtocolVersion, BinaryVersion: version}
}

// exchangeHello sends this binary's hello, reads the other's, and agrees on a version.
func exchangeHello(conn *handover.Conn) (handover.Hello, int, error) {
	if err := conn.SendHello(ourHello()); err != nil {
		return handover.Hello{}, 0, err
	}
	theirs, err := conn.RecvHello()
	if err != nil {
		return handover.Hello{}, 0, err
	}
	v, err := handover.Agree(ourHello(), theirs)
	return theirs, v, err
}

// handoverOut is one handover as the old process runs it.
type handoverOut struct {
	s       *server.Server
	c       *server.Connector
	conn    *handover.Conn
	proc    *os.Process
	result  string // --handover-result
	pidfile string // --handover-pidfile

	// exited is closed once proc has exited. Only killProc reaps it: after a handover
	// this process exits, and a next process that died meanwhile must stay a zombie
	// for the supervisor to reap, with its real code (F2 re-review N1).
	exited chan struct{}
	killed atomic.Bool // this process killed proc: the killer aborts, with the real reason

	mu          sync.Mutex // serialises the sends; guards the fields below
	stopSending bool
	pairs, late int
	armed       bool          // the listeners are going over: the child's death aborts at once
	stopped     bool          // StopAccepting succeeded: an abort resumes accepting
	apiDown     bool          // the API server is being shut down: an abort serves it again
	apiDone     chan struct{} // closed once that shutdown has returned
	apiKept     *os.File      // a dup of the API listener for that
	abortErr    error
	finished    bool // the next process acked done: from here on nothing aborts

	abortOnce sync.Once
}

// runHandover hands this process over to --handover-next and writes the outcome to
// --handover-result for the install step (#1561). It returns nil once the next process
// has acked; the caller then exits. On an error this process is still serving
// everything it served before, except sessions already sent.
func runHandover(ctx context.Context, s *server.Server, cfg *CliConfig) error {
	ok, err := handOver(ctx, s, cfg)
	if err != nil {
		writeResult(cfg.HandoverResult, "abort", "reason="+err.Error())
		return err
	}
	writeResult(cfg.HandoverResult, "ok", ok)
	return nil
}

// writeResult records a handover's outcome for the install step, one line:
// "ok at=<unix ns> pid=<new pid> version=<new binary> from=<this binary>" or
// "abort at=<unix ns> reason=<text>". The install step takes only a result newer than
// its own start, by at.
func writeResult(path, status, rest string) {
	line := fmt.Sprintf("%s at=%d %s\n", status, time.Now().UnixNano(), strings.ReplaceAll(rest, "\n", " "))
	if err := writeAtomic(path, line); err != nil {
		logrus.WithError(err).WithField("path", path).Warn("Could not write the handover result; the install step waits for it until its cap")
	}
}

// handOver runs the old process's side; it returns the ok result's fields.
func handOver(ctx context.Context, s *server.Server, cfg *CliConfig) (string, error) {
	if getpid() == 1 {
		// no supervisor (Dockerfile.release): this process's exit at the end would end
		// the PID namespace and every player's connection with it
		return "", errors.New("pid1")
	}
	t0 := time.Now()
	h := &handoverOut{s: s, c: s.Connector(), result: cfg.HandoverResult, pidfile: cfg.HandoverPidfile}
	if err := h.start(cfg.HandoverNext); err != nil {
		return "", err
	}
	defer h.conn.Close()

	// Until the listeners are sent nothing here has changed, and the child's death shows
	// as an error on the socket.
	_ = h.conn.SetDeadline(time.Now().Add(readyTimeout))
	theirs, v, err := exchangeHello(h.conn)
	if err == nil {
		err = h.conn.RecvReady()
	}
	_ = h.conn.SetDeadline(time.Time{})
	if err != nil {
		return "", h.fail(fmt.Errorf("the next process was not ready: %w", err))
	}

	// Spec A5 and the F1 review rulings fix this order.
	h.c.OnCopyPhase(h.lateSession)
	if g := s.Guard(); g != nil {
		sctx, cancel := context.WithTimeout(ctx, storeTimeout)
		if err := g.SaveNow(sctx); err != nil {
			logrus.WithError(err).Warn("handover: a bot-join store write failed (the error names it); a lost state write means the next process restores the last periodic save")
		}
		cancel()
	}
	if err := h.sendListeners(); err != nil {
		return "", h.fail(fmt.Errorf("sending the listeners: %w", err))
	}
	if testHook != nil {
		testHook("before-stop", h)
	}
	if err := h.stop(); err != nil {
		return "", h.fail(err)
	}
	if testHook != nil {
		testHook("after-stop", h)
	}

	pauseStart := time.Now()
	if !h.aborted() {
		h.send(h.c.PauseAll(), &h.pairs)
	}
	unfinished := h.waitHandshakes()
	if !h.aborted() {
		h.send(h.c.PauseAll(), &h.late) // the final sweep takes a session the hook missed
	}

	h.mu.Lock()
	err = h.abortErr
	if err == nil {
		h.stopSending = true
		err = h.conn.SendDone(handover.Done{PauseStart: pauseStart})
	}
	pairs, late := h.pairs, h.late
	h.mu.Unlock()
	if err == nil {
		_ = h.conn.SetDeadline(time.Now().Add(ackTimeout))
		if _, err = h.conn.RecvDone(); err != nil {
			err = fmt.Errorf("no ack from the next process: %w", err)
		}
	}
	if err == nil {
		err = h.finish()
	}
	if err != nil {
		return "", h.fail(err)
	}
	<-h.apiDone
	logrus.Infof("HANDOVER_OUT version=%s to=%s protocol=%d pairs=%d late=%d unfinished=%d ms=%d",
		version, theirs.BinaryVersion, v, pairs, late, unfinished, time.Since(t0).Milliseconds())
	return fmt.Sprintf("pid=%d version=%s from=%s", h.proc.Pid, theirs.BinaryVersion, version), nil
}

// start runs next with the other end of a new socketpair as fd 3, and watches it.
func (h *handoverOut) start(next string) error {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	theirs := os.NewFile(uintptr(fds[1]), "handover-child")
	defer theirs.Close()
	if h.conn, err = handover.NewConn(os.NewFile(uintptr(fds[0]), "handover")); err != nil {
		return err
	}
	argv := append(append([]string{next}, cliArgs...), "--adopt-fd", "3")
	h.proc, err = os.StartProcess(next, argv, &os.ProcAttr{Env: os.Environ(), Files: []*os.File{os.Stdin, os.Stdout, os.Stderr, theirs}})
	if err != nil {
		_ = h.conn.Close()
		return fmt.Errorf("starting %s: %w", next, err)
	}
	h.exited = make(chan struct{})
	go h.watch()
	return nil
}

// watch sees the next process exit, without reaping it. Once the listeners are going over, its death aborts at
// once (F2 review I1): in the tail nothing else here touches the socket for up to 65 s,
// while nobody accepts and the API is down. Before that, the socket shows the death.
func (h *handoverOut) watch() {
	var info unix.Siginfo
	err := unix.Waitid(unix.P_PID, h.proc.Pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
	for err == unix.EINTR {
		err = unix.Waitid(unix.P_PID, h.proc.Pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
	}
	close(h.exited)
	h.mu.Lock()
	armed := h.armed
	h.mu.Unlock()
	if !armed || h.killed.Load() {
		return
	}
	if err != nil {
		h.abort(fmt.Errorf("the next process: waitid: %w", err))
		return
	}
	h.abort(errors.New("the next process exited"))
}

// killChild stops the next process before this end of the socket closes, so it never
// takes an EOF for the old process's death and serves on its own.
func (h *handoverOut) killChild() {
	h.killProc()
	_ = h.conn.Close()
}

func (h *handoverOut) killProc() {
	h.killed.Store(true)
	_ = h.proc.Kill()
	<-h.exited
	_, _ = h.proc.Wait() // reaped here, never by watch
}

// sendListeners sends dups of the game and API listeners and closes the local copies
// it sent. It keeps one more API dup, to serve the API again after an abort.
func (h *handoverOut) sendListeners() error {
	game, err := h.c.ListenerFile()
	if err != nil {
		return fmt.Errorf("game listener: %w", err)
	}
	files, names := []*os.File{game}, []string{"game"}
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	var kept *os.File
	if api := h.s.Api(); api != nil {
		f, err := api.ListenerFile()
		if err != nil {
			return fmt.Errorf("API listener: %w", err)
		}
		files, names = append(files, f), append(names, "api")
		if kept, err = api.ListenerFile(); err != nil {
			return fmt.Errorf("API listener: %w", err)
		}
	}
	h.mu.Lock()
	h.apiKept, h.armed = kept, true
	h.mu.Unlock()
	return h.conn.SendListeners(files, names)
}

// stop stops accepting and starts the API shutdown in one step under h.mu, so an abort
// finds both done or neither and always serves the API again (F2 review I3).
func (h *handoverOut) stop() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.abortErr != nil {
		return h.abortErr
	}
	if err := h.c.StopAccepting(); err != nil {
		return fmt.Errorf("stopping the accept loop: %w", err)
	}
	h.stopped = true
	h.apiDone = make(chan struct{})
	api := h.s.Api()
	if api == nil {
		close(h.apiDone)
		return nil
	}
	h.apiDown = true
	go func() {
		defer close(h.apiDone)
		sctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
		defer cancel()
		_ = api.Shutdown(sctx)
	}()
	return nil
}

// lateSession is the OnCopyPhase hook: a session that reached the copy phase after
// StopAccepting goes over in a late batch.
func (h *handoverOut) lateSession(*server.Session) {
	h.mu.Lock()
	stop := h.stopSending
	h.mu.Unlock()
	if !stop {
		h.send(h.c.PauseAll(), &h.late)
	}
}

// send hands batch over, at most 100 sessions a message. A message the next process
// acknowledged is closed here and never taken back: it may already relay it. The rest
// are adopted back into this process, after the abort.
func (h *handoverOut) send(batch []server.PausedSession, count *int) {
	if len(batch) == 0 {
		return
	}
	var unsent []server.PausedSession
	var err error
	h.mu.Lock()
	for i := 0; i < len(batch); i += sessionsPerSend {
		chunk := batch[i:min(i+sessionsPerSend, len(batch))]
		if h.stopSending {
			unsent = batch[i:]
			break
		}
		var taken bool
		taken, err = h.sendChunk(chunk)
		if taken {
			for _, p := range chunk {
				p.Close()
			}
			*count += len(chunk)
		}
		if err != nil {
			h.stopSending = true
			if unsent = batch[i:]; taken {
				unsent = batch[i+len(chunk):]
			}
			break
		}
	}
	h.mu.Unlock()
	if err != nil {
		h.abort(fmt.Errorf("sending sessions: %w", err))
	}
	for _, p := range unsent {
		if err := h.c.AdoptSession(p); err != nil {
			logrus.WithError(err).WithField("client", p.Facts.ClientAddr).Error("handover: could not take a session back")
		}
		p.Close()
	}
}

// sendChunk sends one message of sessions and waits for its receipt. The next process
// sends the receipt before it adopts, so when none comes this one stops the child and
// looks once more: a receipt still in the socket means the child took them; without
// one it never relayed a byte of them, and they can be taken back.
func (h *handoverOut) sendChunk(chunk []server.PausedSession) (taken bool, err error) {
	if err := h.conn.SendSessions(chunk); err != nil {
		h.killProc()
		return false, err
	}
	_ = h.conn.SetDeadline(time.Now().Add(ackTimeout))
	_, err = h.conn.RecvTaken()
	_ = h.conn.SetDeadline(time.Time{})
	if err == nil {
		return true, nil
	}
	h.killProc()
	_ = h.conn.SetDeadline(time.Now().Add(time.Second))
	_, rerr := h.conn.RecvTaken()
	return rerr == nil, fmt.Errorf("no receipt for %d sessions: %w", len(chunk), err)
}

// waitHandshakes waits up to handshakeTail for the handshakes this process still
// holds, and stops waiting within 100 ms of an abort.
func (h *handoverOut) waitHandshakes() int {
	deadline := time.Now().Add(handshakeTail)
	for {
		n := h.c.WaitHandshakes(min(100*time.Millisecond, time.Until(deadline)))
		if n == 0 || h.aborted() || !time.Now().Before(deadline) {
			return n
		}
	}
}

// aborted: after an abort nothing is paused again; this process keeps its sessions.
func (h *handoverOut) aborted() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.abortErr != nil
}

// finish ends the handover once the ack is in, unless the next process died first and
// an abort already took everything back.
func (h *handoverOut) finish() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.abortErr == nil {
		h.finished = true
	}
	return h.abortErr
}

// fail aborts with err and returns the reason of the abort that ran, which may be an
// earlier one (the child's death seen by watch).
func (h *handoverOut) fail(err error) error {
	h.abort(err)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.abortErr != nil {
		return h.abortErr
	}
	return err
}

// abort undoes a handover (F1 review N3): first stop sending, so no session is paused
// again for a dead child, then accept and serve the API again. Failing to accept again
// is fatal: the pod must restart rather than stay Ready while it accepts nothing.
// sendListeners, stop and finish change their fields under h.mu, so abort sees each
// step whole (F2 review I3).
func (h *handoverOut) abort(reason error) {
	h.abortOnce.Do(func() {
		h.mu.Lock()
		if h.finished {
			h.mu.Unlock()
			return
		}
		h.stopSending, h.abortErr = true, reason
		stopped, apiDown, apiKept := h.stopped, h.apiDown, h.apiKept
		h.apiKept = nil
		h.mu.Unlock()
		h.c.OnCopyPhase(nil)
		h.killChild()
		// the next process writes the pidfile right after its done ack, and may have
		// died before this process took that ack in (F2 re-review N1)
		writePidfile(h.pidfile)
		if g := h.s.Guard(); g != nil {
			g.ResumeSaves()
		}
		if stopped {
			if err := h.c.ResumeAccepting(); err != nil {
				h.fatal(reason, "accepting again failed", err)
			}
		}
		if apiDown {
			if err := h.s.ServeApi(apiKept); err != nil {
				h.fatal(reason, "serving the API again failed", err)
			}
		} else if apiKept != nil {
			_ = apiKept.Close()
		}
	})
}

func (h *handoverOut) fatal(reason error, what string, err error) {
	logrus.Errorf("HANDOVER_ABORT reason=%v; %s: %v", reason, what, err)
	writeResult(h.result, "abort", fmt.Sprintf("reason=%v; %s: %v", reason, what, err))
	os.Exit(1)
}

// adopt runs a process started with --adopt-fd: it takes over the listeners and the
// sessions of the process that started it, and returns the server it now runs.
func adopt(ctx context.Context, cfg *CliConfig, fd int, wg *sync.WaitGroup) *server.Server {
	conn, err := handover.NewConn(os.NewFile(uintptr(fd), "handover"))
	if err != nil {
		logrus.WithError(err).Fatal("handover: no handover socket")
	}
	theirs, v, err := exchangeHello(conn)
	if err != nil {
		logrus.WithError(err).Fatal("handover: hello")
	}
	s, err := server.NewServerForHandover(ctx, &cfg.ServerConfig)
	if err != nil {
		logrus.WithError(err).Fatal("Could not setup server")
	}
	select {
	case <-s.Ready():
	case <-ctx.Done():
		os.Exit(1)
	}
	if err := conn.SendReady(); err != nil {
		logrus.WithError(err).Fatal("handover: sending ready")
	}
	files, names, err := conn.RecvListeners()
	if err != nil {
		logrus.WithError(err).Fatal("handover: receiving the listeners")
	}
	var game, api *os.File
	for i, name := range names {
		switch name {
		case "game":
			game = files[i]
		case "api":
			api = files[i]
		default:
			_ = files[i].Close()
		}
	}
	if game == nil {
		logrus.Fatal("handover: no game listener")
	}

	// The API serves at once: it does not depend on the bot-join state (F2 review M2).
	if api != nil {
		if err := s.ServeApi(api); err != nil {
			logrus.WithError(err).Fatal("handover: could not serve the API")
		}
	}
	// Accepting waits for the bot-join reload (F1 ruling 4); adopting the sessions,
	// which the old process has already paused, does not. Added to wg here, not in the
	// goroutine, so a SIGINT's wg.Wait waits for Run (F2 review M8).
	wg.Add(1)
	go func() {
		defer wg.Done()
		if g := s.Guard(); g != nil {
			rctx, cancel := context.WithTimeout(ctx, storeTimeout)
			if err := g.Reload(rctx); err != nil {
				logrus.WithError(err).Warn("handover: a bot-join reload step failed (the error names it); state not restored here restores on each server's first join")
			}
			cancel()
		}
		s.Connector().UseInheritedListener(game)
		s.Run()
	}()
	go receiveSessions(conn, s, cfg, theirs, v)
	return s
}

// receiveSessions adopts every batch until done, then acks and takes the pidfile. This
// process writes the pidfile only once it is the router (F2 review I4): after the done
// ack, or when the old process died mid-handover. On an error of its own it exits
// non-zero and leaves the pidfile alone; the old process sees the death and aborts.
func receiveSessions(conn *handover.Conn, s *server.Server, cfg *CliConfig, theirs handover.Hello, v int) {
	defer conn.Close()
	pairs := 0
	var mainBatchIn time.Time
	for {
		kind, err := conn.Next()
		if err != nil {
			takeOver(cfg, "handover: the old process stopped before it was done", err)
			return
		}
		switch kind {
		case handover.KindSessions:
			batch, err := conn.RecvSessions()
			if err == nil {
				err = conn.SendTaken(len(batch))
			}
			// without the receipt a live old process takes these back, and adopting them
			// too would relay twice; a gone one cannot, so they live only here now
			if err != nil && !oldGone(err) {
				for _, p := range batch {
					p.Close()
				}
				takeOver(cfg, "handover: receiving sessions", err) // exits
				return
			}
			for _, p := range batch {
				if aerr := s.Connector().AdoptSession(p); aerr != nil {
					logrus.WithError(aerr).WithField("client", p.Facts.ClientAddr).Error("handover: could not adopt a session")
				} else {
					pairs++
				}
				p.Close()
			}
			if err != nil {
				takeOver(cfg, "handover: receiving sessions", err)
				return
			}
			if mainBatchIn.IsZero() {
				mainBatchIn = time.Now()
			}
		case handover.KindDone:
			d, err := conn.RecvDone()
			if err == nil {
				err = conn.SendDone(handover.Done{})
			}
			if err != nil {
				takeOver(cfg, "handover: finishing", err)
				return
			}
			writePidfile(cfg.HandoverPidfile)
			pause := time.Duration(0)
			if !mainBatchIn.IsZero() {
				pause = mainBatchIn.Sub(d.PauseStart)
			}
			logrus.Infof("HANDOVER_IN version=%s from=%s protocol=%d pairs=%d pauseMs=%.2f",
				version, theirs.BinaryVersion, v, pairs, float64(pause.Microseconds())/1000)
			return
		default:
			conn.Discard()
			logrus.WithField("kind", kind).Fatal("handover: unexpected message")
		}
	}
}

// takeOver ends a handover that broke off. When the old process died (its end of the
// socket closed) this process holds the listeners: it serves on as the router and takes
// the pidfile. Any other error is this process's own, and it exits.
func takeOver(cfg *CliConfig, what string, err error) {
	if !oldGone(err) {
		logrus.WithError(err).Fatal(what)
	}
	logrus.WithError(err).Error(what + "; serving on")
	writePidfile(cfg.HandoverPidfile)
}

// oldGone reports whether err is the old process's end of the socket closing: the old
// process closes it only after it killed this one, so here it means it died.
func oldGone(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

// getpid is os.Getpid; a variable for the tests.
var getpid = os.Getpid
