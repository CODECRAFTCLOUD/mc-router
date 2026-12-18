package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/itzg/mc-router/botguard"
	"github.com/itzg/mc-router/lobby"
	"github.com/itzg/mc-router/mcproto"
	"github.com/sirupsen/logrus"
)

// lobbyReachedBytes is how much the lobby sends a client before the session
// counts as having reached the game (chunk data; a refused login or a failed
// configuration stage sends a few KB). Retuned from the lab (spec item 14).
const lobbyReachedBytes = 64 << 10

// waitingMarkerRefresh is how often an open waiting-lobby session renews its
// marker; a variable only so tests can shorten it.
var waitingMarkerRefresh = botguard.WaitingMarkerRefresh

// lobbyHealth is one lobby's health checker (*lobby.Checker).
type lobbyHealth interface {
	Healthy() bool
	Epoch() uint64
	AfterNextCheck(ctx context.Context) (healthy bool, epoch uint64)
}

// lobbies is the lobby routing wired into the connector (uniz fork).
type lobbies struct {
	reg     *Lobbies
	m       *lobby.Metrics
	health  map[string]lobbyHealth // "waiting" | "bot"
	exempts markerExempts
}

// markerExemptWindow bounds the detector exemption a waiting marker gives:
// one join per player and server per window on this replica (#1990, as the
// NetherNet router). A marker lives as long as its lobby session, so without
// the bound one name holding one could hide a stream of joins from the
// detector.
const markerExemptWindow = time.Minute

// markerExempts remembers when each player and server last had its exempt join.
type markerExempts struct {
	mu      sync.Mutex
	at      map[string]time.Time
	sweptAt time.Time
}

// first reports whether key's join is the one exempt join of its window, and
// takes it.
func (e *markerExempts) first(key string, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.at == nil {
		e.at = map[string]time.Time{}
	}
	if now.Sub(e.sweptAt) >= markerExemptWindow { // bounds the map to keys seen this window
		e.sweptAt = now
		for k, t := range e.at {
			if now.Sub(t) >= markerExemptWindow {
				delete(e.at, k)
			}
		}
	}
	if t, ok := e.at[key]; ok && now.Sub(t) < markerExemptWindow {
		return false
	}
	e.at[key] = now
	return true
}

// UseLobbies turns on lobby routing for annotated routes; it needs the bot
// guard (UseBotGuard), whose store holds the lobby keys and whose settings
// hold the lobby switches.
func (c *Connector) UseLobbies(reg *Lobbies, m *lobby.Metrics, waiting, bot lobbyHealth) {
	c.lobby = &lobbies{reg: reg, m: m, health: map[string]lobbyHealth{"waiting": waiting, "bot": bot}}
}

// lobbyLabel is a lobby kind's metric label and Lobbies kind.
func lobbyLabel(k botguard.LobbyKind) string {
	if k == botguard.LobbyBot {
		return "bot"
	}
	return "waiting"
}

// join is one join attempt on a route with a server id.
type join struct {
	front                       net.Conn
	clientAddr                  net.Addr
	preRead                     io.Reader // the client's bytes so far, replayed to the destination
	hs                          []byte    // preRead's bytes, read once a lobby may take the join
	serverAddress, resolvedHost string
	player                      *PlayerInfo
	intent                      mcproto.State
	protocol                    int
	serverID, src, name         string
	srcOK                       bool
	waker                       WakerFunc
	scalingTarget               ScalingTarget
	backendHostPort             string
	annotation                  string // uniz.host/waitingLobby: "on" | "maintenance" | ""
	lobbyName                   bool   // the join came on the server's lobby name
	held                        bool   // the player holds a waiting marker
	challenged                  bool
}

// guardJoin runs the bot guard and the lobby table (spec §Where a join goes)
// for one join. proceed: run today's code from the probe on, with j.preRead
// as the client's bytes; awake, when not nil, is the answer of the probe it
// already ran. With every lobby off, or no lobby annotation, it is today's
// guard: admit, then today's challenge for a challenged join.
func (c *Connector) guardJoin(j *join) (proceed, handedOver bool, awake *bool) {
	waitingOn := false
	if c.lobby != nil {
		_, j.annotation, j.lobbyName = c.routes.GetLobbyInfo(j.resolvedHost)
		on, _ := c.bot.guard.Lobby().On(botguard.LobbyJavaWaiting, j.serverID)
		waitingOn = on && j.annotation != ""
	}
	if j.annotation != "" {
		// a lobby may replay the client's bytes: keep them for today's code too
		j.hs, _ = io.ReadAll(j.preRead)
		j.preRead = bytes.NewReader(j.hs)
	}
	if waitingOn && j.srcOK && j.name != "" {
		held, err := c.bot.store.WaitingMarker(c.ctx, j.serverID, botguard.JavaPlayerKey(j.src, j.name))
		j.held = err == nil && held // a store error is not held
	}
	// only the detector's count is bounded: the failure-memory exemption is the marker's alone
	uncounted := j.held && c.lobby.exempts.first(j.serverID+":"+botguard.JavaPlayerKey(j.src, j.name), c.bot.now())
	j.challenged = c.bot.admit(c.ctx, j.serverID, j.src, j.name, j.srcOK, uncounted) == challenged
	if j.challenged && j.annotation != "" {
		// Only a join a lobby could take reads the pass first: a pass holder
		// is admitted (the waiting lobby, or the server; never the bot lobby
		// again). With every lobby off, today's challenge decides the pass
		// with its one read (ruling N-1).
		if botOn, _ := c.bot.guard.Lobby().On(botguard.LobbyBot, j.serverID); waitingOn || botOn {
			held, err := c.bot.store.RejoinPassHeld(c.ctx, j.serverID, j.src, c.bot.now())
			switch {
			case err != nil: // never an admit, never a lobby
				return c.bot.challenge(c.ctx, j.front, j.serverID, j.src, j.name, j.protocol), false, nil
			case held:
				c.bot.m.BotChallenge.WithLabelValues(j.serverID, "passed").Inc()
				j.challenged = false
			}
		}
	}

	// a challenged join is decided without the probe, so a bot costs the
	// customer's backend no dial (ruling R-6)
	if waitingOn && !j.challenged {
		up := c.probe(j.backendHostPort)
		awake = &up
	}
	route, wake := lobby.Today, false
	if j.challenged || awake != nil {
		route, wake = lobby.DecideJava(lobby.JavaJoin{Annotation: j.annotation, LobbyName: j.lobbyName,
			Challenge: j.challenged, Awake: awake != nil && *awake, WakerArmed: j.waker != nil,
			WakeAllowed: c.playerAllowedToWake(j.resolvedHost, j.player)})
	}
	proceed, handedOver = c.dispatch(j, route, wake)
	return proceed, handedOver, awake
}

// dispatch sends the join where route says; proceed means today's code from
// the probe on. Every Route value is listed (ruling R-4).
func (c *Connector) dispatch(j *join, route lobby.Route, wake bool) (proceed, handedOver bool) {
	switch route {
	case lobby.Today, lobby.Customer:
		return true, false
	case lobby.DenyKick:
		_ = mcproto.WriteLoginDisconnect(j.front, kickJSON(kickDeny, j.protocol))
		return false, false
	case lobby.Waiting:
		if handedOver, handled := c.routeWaitingLobby(j, wake); handled {
			return false, handedOver
		}
		return true, false // today's code; a lobby name as the server's own host (I-8)
	case lobby.Bot:
		if handedOver, handled := c.routeBotLobby(j); handled {
			return false, handedOver
		}
		return c.bot.challenge(c.ctx, j.front, j.serverID, j.src, j.name, j.protocol), false
	case lobby.Challenge:
		return c.bot.challenge(c.ctx, j.front, j.serverID, j.src, j.name, j.protocol), false
	default: // not a Route: never weaker than today's guard
		if j.challenged {
			return c.bot.challenge(c.ctx, j.front, j.serverID, j.src, j.name, j.protocol), false
		}
		return true, false
	}
}

// lobbyConditions checks every condition a route to lobby kind needs, the
// store's included (the loop count, or the bot-lobby rate and marker, are
// written here). pk is the player key; reason "" means every condition holds,
// else it is the lobby_fallbacks_total reason (contract C4).
func (c *Connector) lobbyConditions(ctx context.Context, kind botguard.LobbyKind, serverID, src string, srcOK bool, name string, protocol int) (pk string, reason string) {
	st := c.bot.guard.Lobby()
	if on, why := st.On(kind, serverID); !on {
		return "", why
	}
	switch {
	case !st.JavaVersionOK(protocol):
		return "", "version"
	case !c.lobby.health[lobbyLabel(kind)].Healthy():
		return "", "health"
	case !srcOK:
		return "", "source" // no safe key without a trusted source
	case name == "":
		return "", "name"
	}
	now := c.bot.now()
	if kind == botguard.LobbyBot {
		n, err := c.bot.store.BotLobbySend(ctx, src, now)
		switch {
		case err != nil:
			return "", "store_error"
		case n > int64(st.BotRatePerMinute):
			return "", "rate_limit"
		}
		if err := c.bot.store.PutBotLobbyMarker(ctx, serverID, src, name, now); err != nil {
			return "", "store_error"
		}
		return botguard.JavaPlayerKey(src, name), ""
	}
	pk = botguard.JavaPlayerKey(src, name)
	failed, err := c.bot.store.LobbyFailed(ctx, serverID, pk)
	switch {
	case err != nil:
		return "", "store_error"
	case failed:
		return "", "failure_memory"
	}
	n, err := c.bot.store.LobbyLoop(ctx, serverID, pk)
	switch {
	case err != nil:
		return "", "store_error"
	case n > botguard.LobbyLoopLimit:
		return "", "loop_guard"
	}
	return pk, ""
}

// fallback counts a lobby route the table chose that gets today's behaviour.
func (c *Connector) fallback(kind botguard.LobbyKind, reason string) {
	c.lobby.m.Fallbacks.WithLabelValues(lobbyLabel(kind), reason).Inc()
}

// routeBotLobby sends a challenged join to the bot lobby when every condition
// holds; handled false means the caller runs today's challenge. No byte
// reaches the client before that answer.
func (c *Connector) routeBotLobby(j *join) (handedOver, handled bool) {
	if _, reason := c.lobbyConditions(c.ctx, botguard.LobbyBot, j.serverID, j.src, j.srcOK, j.name, j.protocol); reason != "" {
		if reason != "switch" && reason != "canary" { // a bot lobby that is off is no fallback (M-2 ruling)
			c.fallback(botguard.LobbyBot, reason)
		}
		return false, false
	}
	conn, err := c.dialLobby("bot", j)
	if err != nil {
		c.fallback(botguard.LobbyBot, "dial")
		return false, false
	}
	c.bot.m.BotChallenge.WithLabelValues(j.serverID, "bot_lobby").Inc()
	c.lobby.m.Routes.WithLabelValues("bot").Inc()
	return c.startLobbySession(j, conn, "bot", "", false, nil), true
}

// routeWaitingLobby sends a join to the waiting lobby when every condition
// holds, and then fires the wake when wake is set; handled false means the
// caller runs today's code. No byte reaches the client before that answer.
func (c *Connector) routeWaitingLobby(j *join, wake bool) (handedOver, handled bool) {
	k := botguard.LobbyJavaWaiting
	epoch := c.lobby.health["waiting"].Epoch() // before the health condition: a flip after it then differs
	pk, reason := c.lobbyConditions(c.ctx, k, j.serverID, j.src, j.srcOK, j.name, j.protocol)
	if reason != "" {
		c.fallback(k, reason)
		return false, false
	}
	conn, err := c.dialLobby("waiting", j)
	if err != nil {
		c.fallback(k, "dial")
		return false, false
	}
	if err := c.bot.store.PutWaitingMarker(c.ctx, j.serverID, pk, c.bot.now()); err != nil {
		_ = conn.Close()
		c.fallback(k, "store_error")
		return false, false
	}
	// The failure memory is never written after a transfer the lobby itself
	// sent (ruling M14): the send-back and the drain arrive on the lobby name,
	// the "asleep, wakeable" transfer inside the marker's grace, the bot-lobby
	// pass with a live rj: pass. A transfer from elsewhere is not exempt.
	exempt := j.intent == mcproto.StateTransfer && (j.lobbyName || j.held || c.passHeld(j))
	if wake {
		logrus.WithField("serverAddress", j.serverAddress).Info("Waking backend; player waits in the lobby")
		c.fireWake(j.serverAddress, j.scalingTarget, j.waker)
	}
	c.lobby.m.Routes.WithLabelValues("waiting").Inc()
	return c.startLobbySession(j, conn, "waiting", pk, exempt, &epoch), true
}

// passHeld reports whether the join's source holds a rejoin pass; a store
// error is no pass.
func (c *Connector) passHeld(j *join) bool {
	held, err := c.bot.store.RejoinPassHeld(c.ctx, j.serverID, j.src, c.bot.now())
	return err == nil && held
}

// dialLobby dials lobby kind and writes the PROXY header (the lobby Velocity
// refuses a connection without one) and the client's bytes so far.
func (c *Connector) dialLobby(kind string, j *join) (net.Conn, error) {
	addr, ok := c.lobby.reg.Addr(kind)
	if !ok {
		return nil, errors.New("no lobby Service")
	}
	conn, err := net.DialTimeout("tcp", addr.String(), c.backendDialTimeout)
	if err != nil {
		return nil, err
	}
	header, err := proxyHeaderTo(j.front, j.clientAddr)
	if err == nil {
		_ = conn.SetWriteDeadline(time.Now().Add(handshakeTimeout))
		if _, err = header.WriteTo(conn); err == nil {
			_, err = conn.Write(j.hs)
		}
		_ = conn.SetWriteDeadline(noDeadline)
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// startLobbySession runs the copy phase between the client and the lobby
// conn. A lobby session never mints (BotID stays empty, I-23) and is counted
// under lobby:<kind> with no scaling target, so it never touches the customer
// server's counts or down-scaler.
// epoch is the lobby's health epoch at route time (nil for the bot lobby).
func (c *Connector) startLobbySession(j *join, conn net.Conn, kind, pk string, exempt bool, epoch *uint64) (handedOver bool) {
	facts := SessionFacts{
		ServerAddress:   "lobby:" + kind,
		ResolvedHost:    j.resolvedHost,
		BackendHostPort: conn.RemoteAddr().String(),
		Began:           time.Now(),
		CleanupMetrics:  true,
		Lobby:           kind,
		LobbyServerID:   j.serverID,
		LobbyKey:        pk,
		LobbyExempt:     exempt,
	}
	if j.clientAddr != nil {
		facts.ClientAddr = j.clientAddr.String()
	}
	if j.player != nil {
		facts.PlayerName, facts.PlayerUUID = j.player.Name, j.player.Uuid.String()
	}
	if err := j.front.SetReadDeadline(noDeadline); err != nil {
		_ = conn.Close()
		return false
	}
	c.countActive(facts.ServerAddress, facts.BackendHostPort, nil, j.player)
	s := newSession(facts, j.front, conn, j.clientAddr, j.player, nil)
	if epoch != nil {
		s.lobbyEpoch, s.lobbyEpochSet = *epoch, true
	}
	return c.runLobbySession(s)
}

// lobbyReached reports whether the session reached the game: a pause before
// said so, or the lobby has sent the client lobbyReachedBytes.
func (s *Session) lobbyReached() bool {
	return s.Facts.LobbyReached || s.b2c.written.Load() >= lobbyReachedBytes
}

// runLobbySession copies a lobby session (a fresh or an adopted one) until it
// ends or is handed over. A waiting-lobby session keeps its marker fresh while
// it runs; at its end (not a handover) the marker gets its 30 s grace, and a
// session that did not reach the game and is not exempt may write the failure
// memory. Nothing is written for a bot-lobby session (N-9).
func (c *Connector) runLobbySession(s *Session) (handedOver bool) {
	f := s.Facts
	waiting := f.Lobby == "waiting" && f.LobbyKey != "" && c.bot != nil && c.lobby != nil
	stop := make(chan struct{})
	var wg sync.WaitGroup
	if waiting {
		wg.Go(func() { c.refreshWaitingMarker(f.LobbyServerID, f.LobbyKey, stop) })
	}
	handedOver = c.runCopyPhase(s)
	close(stop)
	wg.Wait()
	if handedOver {
		return true // the adopter refreshes and ends it
	}
	c.uncountActive(f.ServerAddress, f.BackendHostPort, nil, s.playerInfo)
	c.connectionsCond.Signal()
	_ = s.Front.Close() // the client is gone before the session's end is judged
	if waiting {
		go c.endWaitingSession(s)
	}
	return false
}

// refreshWaitingMarker renews the waiting marker every waitingMarkerRefresh
// until stop. A lost marker is written again (ruling R-3); no error ends the
// session.
func (c *Connector) refreshWaitingMarker(serverID, pk string, stop <-chan struct{}) {
	t := time.NewTicker(waitingMarkerRefresh)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-c.ctx.Done():
			return
		case <-t.C:
		}
		if err := c.bot.store.RefreshLobbyKeys(c.ctx, serverID, pk, ""); errors.Is(err, botguard.ErrWaitingMarkerLost) {
			_ = c.bot.store.PutWaitingMarker(c.ctx, serverID, pk, time.Now())
		}
	}
}

// endWaitingSession runs after a waiting-lobby session ended in this
// process: the marker's grace, then the failure memory, written only when the
// session did not reach the game, is not exempt, the lobby's next health check
// passed, and (for a session routed here) the lobby did not go unhealthy since
// the route (ruling M5).
func (c *Connector) endWaitingSession(s *Session) {
	f := s.Facts
	_ = c.bot.store.EndLobbyKeys(context.WithoutCancel(c.ctx), f.LobbyServerID, f.LobbyKey, "")
	if s.lobbyReached() || f.LobbyExempt {
		return
	}
	healthy, epoch := c.lobby.health["waiting"].AfterNextCheck(c.ctx)
	if !healthy || s.lobbyEpochSet && epoch != s.lobbyEpoch {
		return
	}
	if c.bot.store.MarkLobbyFailed(context.WithoutCancel(c.ctx), f.LobbyServerID, f.LobbyKey) == nil {
		c.lobby.m.FailWrites.WithLabelValues("waiting").Inc()
	}
}
