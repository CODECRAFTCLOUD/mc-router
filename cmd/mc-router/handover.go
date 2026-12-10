//go:build linux

package main

// In-place handover (zero-drop roll, spec A2-A6). On SIGUSR2 this process starts
// --handover-next with --adopt-fd 3, gives it the listeners and every session in the
// copy phase over the socket on fd 3, and exits; the pod and its sockets stay up.

import (
	"context"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/itzg/mc-router/handover"
	"github.com/itzg/mc-router/server"
	"github.com/sirupsen/logrus"
)

var handoverSignals = []os.Signal{syscall.SIGUSR2}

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
	s    *server.Server
	c    *server.Connector
	conn *handover.Conn
	proc *os.Process

	mu          sync.Mutex // serialises the sends; guards the fields below
	stopSending bool
	pairs, late int
	stopped     bool     // StopAccepting succeeded: an abort resumes accepting
	apiDown     bool     // the API server was shut down: an abort serves it again
	apiKept     *os.File // a dup of the API listener for that
	abortErr    error

	abortOnce sync.Once
}

// runHandover hands this process over to --handover-next. It returns nil once the
// next process has acked; the caller then exits. On an error this process is still
// serving everything it served before, except sessions already sent.
func runHandover(ctx context.Context, s *server.Server, cfg *CliConfig) error {
	t0 := time.Now()
	h := &handoverOut{s: s, c: s.Connector()}
	if err := h.start(cfg.HandoverNext); err != nil {
		return err
	}
	defer h.conn.Close()

	// Until the listeners are sent, nothing here has changed.
	_ = h.conn.SetDeadline(time.Now().Add(readyTimeout))
	theirs, v, err := exchangeHello(h.conn)
	if err == nil {
		err = h.conn.RecvReady()
	}
	_ = h.conn.SetDeadline(time.Time{})
	if err != nil {
		h.killChild()
		return fmt.Errorf("the next process was not ready: %w", err)
	}

	// Spec A5 and the F1 review rulings fix this order.
	h.c.OnCopyPhase(h.lateSession)
	if g := s.Guard(); g != nil {
		sctx, cancel := context.WithTimeout(ctx, storeTimeout)
		if err := g.SaveNow(sctx); err != nil {
			logrus.WithError(err).Warn("handover: could not save the bot-join state; the next process restores the last periodic save")
		}
		cancel()
	}
	if err := h.sendListeners(); err != nil {
		h.giveUp()
		return fmt.Errorf("sending the listeners: %w", err)
	}
	h.mu.Lock()
	err = h.c.StopAccepting()
	h.stopped = err == nil
	h.mu.Unlock()
	if err != nil {
		h.giveUp()
		return fmt.Errorf("stopping the accept loop: %w", err)
	}

	apiDone := make(chan struct{})
	if api := s.Api(); api != nil {
		h.mu.Lock()
		h.apiDown = true
		h.mu.Unlock()
		go func() {
			defer close(apiDone)
			sctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
			defer cancel()
			_ = api.Shutdown(sctx)
		}()
	} else {
		close(apiDone)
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
		_, err = h.conn.RecvDone()
		if err != nil {
			err = fmt.Errorf("no ack from the next process: %w", err)
		}
	}
	if err != nil {
		h.abort(err)
		return err
	}
	<-apiDone
	_ = h.proc.Release()
	logrus.Infof("HANDOVER_OUT version=%s to=%s protocol=%d pairs=%d late=%d unfinished=%d ms=%d",
		version, theirs.BinaryVersion, v, pairs, late, unfinished, time.Since(t0).Milliseconds())
	return nil
}

// start runs next with the other end of a new socketpair as fd 3.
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
	return nil
}

// killChild stops the next process before this end of the socket closes, so it never
// takes an EOF for the old process's death and serves on its own.
func (h *handoverOut) killChild() {
	h.killProc()
	_ = h.conn.Close()
}

func (h *handoverOut) killProc() {
	_ = h.proc.Kill()
	_, _ = h.proc.Wait()
}

// giveUp undoes a handover that failed before StopAccepting.
func (h *handoverOut) giveUp() {
	h.c.OnCopyPhase(nil)
	h.killChild()
	if h.apiKept != nil {
		_ = h.apiKept.Close()
	}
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
	if api := h.s.Api(); api != nil {
		f, err := api.ListenerFile()
		if err != nil {
			return fmt.Errorf("API listener: %w", err)
		}
		files, names = append(files, f), append(names, "api")
		if h.apiKept, err = api.ListenerFile(); err != nil {
			return fmt.Errorf("API listener: %w", err)
		}
	}
	return h.conn.SendListeners(files, names)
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
// holds, and stops waiting at an abort.
func (h *handoverOut) waitHandshakes() int {
	deadline := time.Now().Add(handshakeTail)
	for {
		n := h.c.WaitHandshakes(min(time.Second, time.Until(deadline)))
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

// abort undoes a handover that failed after the listeners were sent (F1 review N3):
// first stop sending, so no session is paused again for a dead child, then accept and
// serve the API again. Failing to accept again is fatal: the pod must restart rather
// than stay Ready while it accepts nothing.
func (h *handoverOut) abort(reason error) {
	h.abortOnce.Do(func() {
		h.mu.Lock()
		h.stopSending, h.abortErr = true, reason
		stopped, apiDown, apiKept := h.stopped, h.apiDown, h.apiKept
		h.apiKept = nil
		h.mu.Unlock()
		h.c.OnCopyPhase(nil)
		h.killChild()
		if stopped {
			if err := h.c.ResumeAccepting(); err != nil {
				logrus.Errorf("HANDOVER_ABORT reason=%v; accepting again failed: %v", reason, err)
				os.Exit(1)
			}
		}
		if apiDown {
			if err := h.s.ServeApi(apiKept); err != nil {
				logrus.Errorf("HANDOVER_ABORT reason=%v; serving the API again failed: %v", reason, err)
				os.Exit(1)
			}
		} else if apiKept != nil {
			_ = apiKept.Close()
		}
	})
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

	// Accepting waits for the bot-join reload (F1 ruling 4); adopting the sessions,
	// which the old process has already paused, does not.
	go func() {
		if g := s.Guard(); g != nil {
			rctx, cancel := context.WithTimeout(ctx, storeTimeout)
			if err := g.Reload(rctx); err != nil {
				logrus.WithError(err).Warn("handover: could not reload the bot-join state; it restores on each server's first join")
			}
			cancel()
		}
		s.Connector().UseInheritedListener(game)
		wg.Go(s.Run)
		if api != nil {
			if err := s.ServeApi(api); err != nil {
				logrus.WithError(err).Error("handover: could not serve the API")
			}
		}
	}()
	go receiveSessions(conn, s, cfg, theirs, v)
	return s
}

// receiveSessions adopts every batch until done, then acks and takes the pidfile.
func receiveSessions(conn *handover.Conn, s *server.Server, cfg *CliConfig, theirs handover.Hello, v int) {
	defer conn.Close()
	// it holds the listeners: from here on it is the router, also if the old one died
	defer writePidfile(cfg.HandoverPidfile)
	pairs := 0
	var mainBatchIn time.Time
	for {
		kind, err := conn.Next()
		if err != nil {
			logrus.WithError(err).Error("handover: the old process stopped before it was done; serving on")
			return
		}
		switch kind {
		case handover.KindSessions:
			batch, err := conn.RecvSessions()
			if err == nil {
				err = conn.SendTaken(len(batch))
			}
			if err != nil {
				// without the receipt the old process takes these back: adopting them too would relay twice
				for _, p := range batch {
					p.Close()
				}
				logrus.WithError(err).Error("handover: receiving sessions; serving on")
				return
			}
			for _, p := range batch {
				if err := s.Connector().AdoptSession(p); err != nil {
					logrus.WithError(err).WithField("client", p.Facts.ClientAddr).Error("handover: could not adopt a session")
				} else {
					pairs++
				}
				p.Close()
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
				logrus.WithError(err).Error("handover: finishing; serving on")
				return
			}
			pause := time.Duration(0)
			if !mainBatchIn.IsZero() {
				pause = mainBatchIn.Sub(d.PauseStart)
			}
			logrus.Infof("HANDOVER_IN version=%s from=%s protocol=%d pairs=%d pauseMs=%.2f",
				version, theirs.BinaryVersion, v, pairs, float64(pause.Microseconds())/1000)
			return
		default:
			logrus.WithField("kind", kind).Error("handover: unexpected message; serving on")
			return
		}
	}
}
