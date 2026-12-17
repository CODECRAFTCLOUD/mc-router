package server

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/pires/go-proxyproto"
	"github.com/sirupsen/logrus"
)

// SessionFacts describes a session in the copy phase: everything the process that
// adopts it needs for its accounting and for its close. Nothing after the clean point
// reads route, bot or k8s state, so these and the two fds are the whole session.
type SessionFacts struct {
	// ClientAddr is the player's address from the PROXY header; the kernel peer is the relay.
	ClientAddr      string `json:"clientAddr"`
	ServerAddress   string `json:"serverAddress"`
	ResolvedHost    string `json:"resolvedHost"`
	BackendHostPort string `json:"backendHostPort"`
	ScalingKey      string `json:"scalingKey,omitempty"`
	PlayerName      string `json:"playerName,omitempty"`
	PlayerUUID      string `json:"playerUuid,omitempty"`
	// BotID and BotSrc are set only when the session mints known-good at close.
	BotID                 string    `json:"botId,omitempty"`
	BotSrc                string    `json:"botSrc,omitempty"`
	Began                 time.Time `json:"began"`
	CleanupMetrics        bool      `json:"cleanupMetrics"`
	CleanupCheckScaleDown bool      `json:"cleanupCheckScaleDown"`
	// A lobby session (uniz fork; omitted otherwise, so an old process reads
	// none and the handover protocol is unchanged). Lobby is "waiting" or
	// "bot"; LobbyKey is the player key the waiting marker and the failure
	// memory use; LobbyReached is set by a pause once the session reached the
	// game; LobbyExempt means the failure memory is never written for it.
	Lobby         string `json:"lobby,omitempty"`
	LobbyServerID string `json:"lobbyServerId,omitempty"`
	LobbyKey      string `json:"lobbyKey,omitempty"`
	LobbyReached  bool   `json:"lobbyReached,omitempty"`
	LobbyExempt   bool   `json:"lobbyExempt,omitempty"`
}

const (
	sessionCopying = iota
	sessionEnding  // a direction ended: this process closes it
	sessionPausing // PauseAll owns it
)

// Session is a connection in the copy phase.
type Session struct {
	Facts       SessionFacts
	Front, Back net.Conn

	c2b, b2c      *relayDir
	clientAddr    net.Addr
	playerInfo    *PlayerInfo
	scalingTarget ScalingTarget

	mu      sync.Mutex
	state   int
	verdict chan bool // PauseAll's answer to a paused pump: true = handed over

	// lobbyEpoch is the waiting lobby's health epoch when this process routed
	// the session (lobbyEpochSet); an adopted session has none.
	lobbyEpoch    uint64
	lobbyEpochSet bool
}

func newSession(facts SessionFacts, front, back net.Conn, clientAddr net.Addr, playerInfo *PlayerInfo, scalingTarget ScalingTarget) *Session {
	return &Session{
		Facts: facts, Front: front, Back: back,
		c2b: newRelayDir(front, back), b2c: newRelayDir(back, front),
		clientAddr: clientAddr, playerInfo: playerInfo, scalingTarget: scalingTarget,
		verdict: make(chan bool, 1),
	}
}

// PausedSession is a stopped session ready to move to another process.
type PausedSession struct {
	Facts SessionFacts
	// Front and Back own duplicates of the session's fds (F_DUPFD_CLOEXEC inside
	// SyscallConn().Control). They come from os.NewFile on a descriptor that is already
	// non-blocking, so in Go 1.27.2 Fd() returns it as is (os/file_unix.go: newFile sets
	// nonblock only for kindSock); net.FileConn calls Fd() itself.
	Front, Back *os.File
	// PendC2B was read from the client and not yet written to the backend; PendB2C the reverse.
	PendC2B, PendB2C []byte
	EOFC2B, EOFB2C   bool

	originals [2]net.Conn // this process's conns, left open by the paused pump
}

// Close releases this process's hold on the session: the files and the original
// conns. Call it once the fds have been sent on, or adopted in this process.
func (p PausedSession) Close() {
	for _, f := range []*os.File{p.Front, p.Back} {
		if f != nil {
			_ = f.Close()
		}
	}
	for _, conn := range p.originals {
		if conn != nil {
			_ = conn.Close()
		}
	}
}

func (c *Connector) initRegistry() {
	if c.sessions == nil {
		c.sessions = map[*Session]struct{}{}
		c.handshakes = map[net.Conn]struct{}{}
	}
}

// trackHandshake counts conn as before the clean point until leaveHandshake.
func (c *Connector) trackHandshake(conn net.Conn) {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	c.initRegistry()
	c.handshakes[conn] = struct{}{}
}

func (c *Connector) leaveHandshake(conn net.Conn) {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	delete(c.handshakes, conn)
}

// addSession registers s and returns the OnCopyPhase hook when it arrived after
// StopAccepting. WaitHandshakes keeps counting s until that hook has returned.
func (c *Connector) addSession(s *Session) (late func(*Session)) {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	c.initRegistry()
	c.sessions[s] = struct{}{}
	delete(c.handshakes, s.Front)
	fn := c.onCopyPhase
	if !c.stopped || fn == nil {
		return nil
	}
	c.lateHooks++
	return func(s *Session) {
		defer func() {
			c.sessMu.Lock()
			c.lateHooks--
			c.sessMu.Unlock()
		}()
		fn(s)
	}
}

func (c *Connector) removeSession(s *Session) {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	delete(c.sessions, s)
}

// runCopyPhase copies s until it ends or is handed over. A handed-over session
// leaves this process's counts and gauges at once: the adopter counts it, whether
// that is another process or this Connector taking it back.
func (c *Connector) runCopyPhase(s *Session) (handedOver bool) {
	late := c.addSession(s)
	defer c.removeSession(s)
	if !c.pumpConnections(s, late) {
		return false
	}
	if s.Facts.CleanupMetrics {
		c.uncountActive(s.Facts.ServerAddress, s.Facts.BackendHostPort, s.scalingTarget, s.playerInfo)
	}
	c.connectionsCond.Signal()
	return true
}

// sessionList returns the sessions in the copy phase.
func (c *Connector) sessionList() []*Session {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	out := make([]*Session, 0, len(c.sessions))
	for s := range c.sessions {
		out = append(out, s)
	}
	return out
}

// OnCopyPhase sets fn to be called, on its own goroutine, for each session that
// reaches the copy phase after StopAccepting (the late batch). Set it before
// StopAccepting: the hook is read when a session registers, so one that registers
// while none is set is never reported. A final PauseAll after WaitHandshakes
// returns still takes such a session (it skips sessions already paused).
func (c *Connector) OnCopyPhase(fn func(*Session)) {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	c.onCopyPhase = fn
}

// StopAccepting closes this process's game listener and waits for the accept loop
// to return. Unlike cancelling c.ctx, it leaves every handshake and session running.
// It keeps one dup of the socket, so the socket stays open (a dup taken earlier with
// ListenerFile keeps serving in the next process) and ResumeAccepting can reopen it.
// When it cannot keep a dup it returns an error and this process keeps accepting.
func (c *Connector) StopAccepting() error {
	c.sessMu.Lock()
	ln, done := c.listener, c.acceptDone
	if ln == nil {
		defer c.sessMu.Unlock()
		if c.stopped {
			return nil
		}
		return errors.New("no game listener to stop")
	}
	kept, err := rawListenerFile(ln)
	if err != nil {
		c.sessMu.Unlock()
		return fmt.Errorf("keeping a copy of the game listener: %w", err)
	}
	if c.keptListener != nil {
		_ = c.keptListener.Close()
	}
	c.stopped, c.listener, c.keptListener = true, nil, kept
	c.sessMu.Unlock()
	_ = ln.Close()
	<-done
	return nil
}

// ResumeAccepting undoes StopAccepting: it reopens the kept listener, wrapped as
// configured, and restarts the accept loop. For a handover that failed after the
// listeners were sent but before the sessions were. The new loop is registered before
// it returns, so a StopAccepting right after it keeps the socket; on an error the dup
// stays kept for another try.
func (c *Connector) ResumeAccepting() error {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	kept := c.keptListener
	if kept == nil {
		return errors.New("no listener kept by StopAccepting")
	}
	raw, err := net.FileListener(kept)
	if err != nil {
		return err
	}
	c.keptListener = nil
	_ = kept.Close()
	ln, done := c.wrapListener(raw), make(chan struct{})
	c.stopped, c.listener, c.acceptDone = false, ln, done
	go c.acceptLoop(ln, done, 0)
	logrus.Info("Resumed accepting Minecraft client connections")
	return nil
}

func (c *Connector) isStopped() bool {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	return c.stopped
}

// acceptStopped reports whether StopAccepting has taken ln from its accept loop.
func (c *Connector) acceptStopped(ln net.Listener) bool {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	return c.listener != ln
}

// WaitHandshakes waits up to timeout for every connection to reach the copy phase or
// end, and returns how many were still before the clean point. A late session counts
// until its OnCopyPhase hook has returned.
func (c *Connector) WaitHandshakes(timeout time.Duration) int {
	deadline := time.Now().Add(timeout)
	for {
		c.sessMu.Lock()
		n := len(c.handshakes) + c.lateHooks
		c.sessMu.Unlock()
		if n == 0 || !time.Now().Before(deadline) {
			return n
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// PauseAll stops every session in the copy phase and returns them, each with
// duplicates of its fds and its unwritten bytes. The paused pumps leave their conns
// open and skip their close accounting: the adopting process owns both from now on.
func (c *Connector) PauseAll() []PausedSession {
	var live []*Session
	for _, s := range c.sessionList() {
		s.mu.Lock()
		if s.state == sessionCopying {
			s.state = sessionPausing
			live = append(live, s)
		}
		s.mu.Unlock()
	}
	paused := make([]PausedSession, len(live))
	ok := make([]bool, len(live))
	var wg sync.WaitGroup
	for i, s := range live {
		wg.Go(func() { paused[i], ok[i] = pauseSession(s) })
	}
	wg.Wait()
	out := paused[:0]
	for i, p := range paused {
		if ok[i] {
			out = append(out, p)
		}
	}
	return out
}

func pauseSession(s *Session) (PausedSession, bool) {
	p := PausedSession{Facts: s.Facts, originals: [2]net.Conn{s.Front, s.Back}}
	p.PendC2B, p.EOFC2B = s.c2b.Pause()
	p.PendB2C, p.EOFB2C = s.b2c.Pause()
	if p.Facts.Lobby != "" {
		p.Facts.LobbyReached = s.lobbyReached()
	}
	// a direction that failed ends the session here, with its error recorded, as the lab does
	if s.relayErr() != nil {
		s.verdict <- false
		return p, false
	}
	var err error
	if p.Front, err = dupConnFile(s.Front, "front"); err == nil {
		if p.Back, err = dupConnFile(s.Back, "back"); err != nil {
			_ = p.Front.Close()
		}
	}
	if err != nil {
		logrus.WithError(err).WithField("client", s.Facts.ClientAddr).Error("Unable to take a paused session's fds; closing it")
		s.verdict <- false
		return p, false
	}
	s.verdict <- true
	return p, true
}

// dupConnFile duplicates the socket under conn (under the PROXY wrapper, if any).
func dupConnFile(conn net.Conn, name string) (*os.File, error) {
	if pc, ok := conn.(*proxyproto.Conn); ok {
		conn = pc.Raw()
	}
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return nil, fmt.Errorf("%T has no fd", conn)
	}
	return dupFile(sc, name)
}

// AdoptSession resumes a session paused by another Connector: it writes the pending
// bytes first, then copies again, with the accounting of a fresh copy-phase session
// except IncrementConnectionsBackend, which the first process already counted.
// It takes ownership of p.Front and p.Back and closes them, on error too.
func (c *Connector) AdoptSession(p PausedSession) error {
	front, err := fileConn(p.Front)
	back, berr := fileConn(p.Back)
	if err = errors.Join(err, berr); err != nil {
		for _, conn := range []net.Conn{front, back} {
			if conn != nil {
				_ = conn.Close()
			}
		}
		return err
	}

	f := p.Facts
	var playerInfo *PlayerInfo
	if f.PlayerName != "" || f.PlayerUUID != "" {
		id, _ := uuid.Parse(f.PlayerUUID)
		playerInfo = &PlayerInfo{Name: f.PlayerName, Uuid: id}
	}
	clientAddr := net.Addr(&net.TCPAddr{})
	if ap, perr := netip.ParseAddrPort(f.ClientAddr); perr == nil {
		clientAddr = net.TCPAddrFromAddrPort(ap)
	}
	scalingTarget := c.adoptedScalingTarget(f)

	s := newSession(f, front, back, clientAddr, playerInfo, scalingTarget)
	s.c2b.pending, s.c2b.sawEOF = p.PendC2B, p.EOFC2B
	s.b2c.pending, s.b2c.sawEOF = p.PendB2C, p.EOFB2C
	if f.CleanupMetrics {
		c.countActive(f.ServerAddress, f.BackendHostPort, scalingTarget, playerInfo)
	}
	if f.CleanupCheckScaleDown && c.downScaler != nil && scalingTarget != nil {
		c.downScaler.Cancel(scalingTarget)
	}
	go c.runAdopted(s)
	return nil
}

func (c *Connector) runAdopted(s *Session) {
	f := s.Facts
	if f.Lobby != "" {
		c.runLobbySession(s)
		return
	}
	if c.runCopyPhase(s) {
		return
	}
	_ = s.Front.Close()
	c.cleanupBackendConnection(s.clientAddr, f.ServerAddress, s.playerInfo, f.BackendHostPort, s.scalingTarget, f.CleanupMetrics, f.CleanupCheckScaleDown)
	if c.bot != nil && f.BotID != "" {
		c.bot.mint(c.ctx, c.routes, f.ResolvedHost, f.BotID, f.BotSrc, f.Began)
	}
}

// fileConn wraps a copy of f's socket and closes f.
func fileConn(f *os.File) (net.Conn, error) {
	if f == nil {
		return nil, errors.New("no fd")
	}
	defer f.Close()
	return net.FileConn(f)
}

// relayErr is the error that ended either direction, other than a pause. Call it only
// after both directions have returned.
func (s *Session) relayErr() error {
	for _, r := range []*relayDir{s.c2b, s.b2c} {
		if r.err != nil && !errors.Is(r.err, errPaused) {
			return r.err
		}
	}
	return nil
}

// countActive adds one session to the active-connection counts and gauges.
func (c *Connector) countActive(serverAddress, backendHostPort string, scalingTarget ScalingTarget, playerInfo *PlayerInfo) {
	c.metrics.SetActiveConnections(atomic.AddInt32(&c.totalActiveConnections, 1))
	c.activeConnections.Increment(backendHostPort)
	if scalingTarget != nil {
		c.scaleActiveConnections.Increment(scalingTarget.ScalingKey())
	}
	c.metrics.SetServerActiveConnections(sanitizeUTF8(serverAddress), c.activeConnections.GetCount(backendHostPort))
	if c.recordLogins && playerInfo != nil {
		c.metrics.SetServerActivePlayerCounts(
			sanitizeUTF8(playerInfo.Name),
			sanitizeUTF8(playerInfo.Uuid.String()),
			sanitizeUTF8(serverAddress),
			1)
	}
}

// uncountActive removes one session from the active-connection counts and gauges.
func (c *Connector) uncountActive(serverAddress, backendHostPort string, scalingTarget ScalingTarget, playerInfo *PlayerInfo) {
	c.metrics.SetActiveConnections(atomic.AddInt32(&c.totalActiveConnections, -1))
	c.activeConnections.Decrement(backendHostPort)
	c.metrics.SetServerActiveConnections(sanitizeUTF8(serverAddress), c.activeConnections.GetCount(backendHostPort))
	if scalingTarget != nil {
		c.scaleActiveConnections.Decrement(scalingTarget.ScalingKey())
	}
	if c.recordLogins && playerInfo != nil {
		c.metrics.SetServerActivePlayerCounts(
			sanitizeUTF8(playerInfo.Name),
			sanitizeUTF8(playerInfo.Uuid.String()),
			sanitizeUTF8(serverAddress),
			0)
	}
}

// adoptedScalingTarget prefers the live route's target, so the down-scaler and the
// waker share one scaling guard; a key-only target stands in when the route is gone.
func (c *Connector) adoptedScalingTarget(f SessionFacts) ScalingTarget {
	if f.ScalingKey == "" {
		return nil
	}
	if _, _, st, _, _ := c.routes.FindBackendForServerAddress(c.ctx, f.ServerAddress); st != nil && st.ScalingKey() == f.ScalingKey {
		return st
	}
	return &keyOnlyScalingTarget{ScalingIndicator: ScalingIndicator{scaling: new(atomic.Bool)}, key: f.ScalingKey}
}

type keyOnlyScalingTarget struct {
	ScalingIndicator
	key string
}

func (t *keyOnlyScalingTarget) ScalingKey() string { return t.key }

// ListenerFile duplicates the game listener's socket: the raw TCP listener, under the
// PROXY wrapper. It works while this process still accepts, and after StopAccepting
// (from the kept dup). Like PausedSession's files, Fd() on it is safe.
func (c *Connector) ListenerFile() (*os.File, error) {
	c.sessMu.Lock()
	ln, kept := c.listener, c.keptListener
	c.sessMu.Unlock()
	if ln == nil && kept != nil {
		return dupFile(kept, "listener")
	}
	return rawListenerFile(ln)
}

// rawListenerFile duplicates the socket under ln (under the PROXY wrapper, if any).
func rawListenerFile(ln net.Listener) (*os.File, error) {
	if pl, ok := ln.(*proxyproto.Listener); ok {
		ln = pl.Listener
	}
	sc, ok := ln.(syscall.Conn)
	if !ok {
		return nil, fmt.Errorf("listener %T has no fd", ln)
	}
	return dupFile(sc, "listener")
}

// UseInheritedListener makes createListener serve on f, wrapped as configured,
// instead of binding a new socket. createListener closes f.
func (c *Connector) UseInheritedListener(f *os.File) {
	c.inheritedListener = f
}

// openListener binds listenAddress, or wraps the inherited listener when there is one.
func (c *Connector) openListener(listenAddress string) (net.Listener, error) {
	f := c.inheritedListener
	if f == nil {
		return net.Listen("tcp", listenAddress)
	}
	c.inheritedListener = nil
	defer f.Close()
	return net.FileListener(f)
}
