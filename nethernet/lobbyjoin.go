package nethernet

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/itzg/mc-router/botguard"
	"github.com/sirupsen/logrus"
)

// The waiting lobby on the join POST (the lobbies spec's Bedrock table):
// serve decides where a join goes with lobby.DecideBedrock, and toLobby hands
// it to the lobby's Geyser when every lobby condition holds. Any condition
// that fails, and any store or forward error, leaves the join on today's path
// with nothing written to the client.

// verify runs Identity.Verify once per join, within WakeHold of the accept,
// and keeps the answer: the marker read, the lobby, the bot check and the wake
// all read the same result. Without a verifier the answer is ErrNoSigningKeys.
func (j *join) verify(ctx context.Context, offer []byte) (Identity, error) {
	if !j.verified {
		j.verified, j.whoErr = true, ErrNoSigningKeys
		if v := j.s.o.Identity; v != nil {
			// Verify ignores cancellation (a shared JWKS fetch, up to 10 s): it
			// runs on the hold's clock.
			hold, cancel := context.WithDeadline(ctx, j.start.Add(j.s.o.WakeHold))
			j.who, j.whoErr = v.Verify(hold, string(offer))
			cancel()
		}
	}
	return j.who, j.whoErr
}

// lobbyFor reports whether the waiting lobby can be considered for b at all:
// hooks wired, a server id to key by and the annotation set. Nothing lobby
// related is read or counted otherwise.
func (j *join) lobbyFor(b Backend) bool {
	return j.s.o.Lobby != nil && b.ServerID != "" && b.WaitingLobby != ""
}

// markerExemptWindow bounds the detector exemption a waiting marker gives:
// one join per player and server per window on this replica, the release
// transfer. A marker lives as long as its lobby session, so without the bound
// one account holding one could hide a stream of joins from the detector.
const markerExemptWindow = time.Minute

// markerHeld reports whether the verified player holds a waiting marker for
// b's server (spec N-1). Read only while the Bedrock waiting lobby is on for
// the server; a failed verify or a store error is "not held".
func (j *join) markerHeld(ctx context.Context, offer []byte, b Backend) bool {
	h := j.s.o.Lobby
	if !j.lobbyFor(b) {
		return false
	}
	if on, _ := h.Settings().On(botguard.LobbyBedrockWaiting, b.ServerID); !on {
		return false
	}
	who, err := j.verify(ctx, offer)
	if err != nil {
		return false
	}
	held, err := h.Store.WaitingMarker(ctx, b.ServerID, botguard.BedrockPlayerKey(who.XUID))
	return err == nil && held
}

// uncounted reports whether a join whose player holds a marker is the one
// detector-exempt join of this player and server in markerExemptWindow. Only
// the detector's count is bounded: the failure-memory exemption is the
// marker's alone.
func (j *join) uncounted(held bool, b Backend) bool {
	if !held {
		return false
	}
	_, first := j.s.markerExempts.reserve(b.ServerID+":"+j.who.XUID, j.s.now())
	return first
}

// toLobby routes the join to the waiting lobby when every lobby condition
// holds, and reports whether it answered the client. A join tries the lobby
// at most once: a lobby name that falls back to the server's own host (I-8)
// is not tried again under maintenance.
func (j *join) toLobby(ctx context.Context, req *http.Request, offer []byte, b Backend, exempt bool) bool {
	if !j.lobbyFor(b) || j.lobbyTried {
		return false
	}
	j.lobbyTried = true
	xuid, reason := j.lobbyConditions(ctx, b, offer)
	if reason != "" {
		j.lobbyFallback(b, reason)
		return false
	}
	return j.answerLobby(ctx, req, offer, b, xuid, exempt)
}

func (j *join) lobbyFallback(b Backend, reason string) {
	j.s.o.Lobby.Metrics.Fallbacks.WithLabelValues("waiting", reason).Inc()
	logrus.WithFields(logrus.Fields{"serverId": b.ServerID, "reason": reason}).Debug("nethernet: waiting lobby not taken: today's behaviour")
}

// lobbyConditions checks every condition of a lobby route and answers the
// verified XUID, or the fallback reason (contract C4). No version check (owner,
// "Bedrock version check") and no trusted source (N-m14). The cheap checks run
// first, so a join that fails one never counts a loop hop.
func (j *join) lobbyConditions(ctx context.Context, b Backend, offer []byte) (xuid, reason string) {
	h := j.s.o.Lobby
	if on, why := h.Settings().On(botguard.LobbyBedrockWaiting, b.ServerID); !on {
		return "", why
	}
	if !h.Healthy() {
		return "", "health"
	}
	who, err := j.verify(ctx, offer)
	if err != nil {
		return "", "identity"
	}
	if lb, ok := h.Table.Waiting(); !ok || len(lb.PodIPs) == 0 {
		return "", "dial" // no ready lobby pod to relay to
	}
	pk := botguard.BedrockPlayerKey(who.XUID)
	failed, err := h.Store.LobbyFailed(ctx, b.ServerID, pk)
	if err != nil {
		return "", "store_error"
	}
	if failed {
		return "", "failure_memory"
	}
	n, err := h.Store.LobbyLoop(ctx, b.ServerID, pk)
	if err != nil {
		return "", "store_error"
	}
	if n > botguard.LobbyLoopLimit {
		return "", "loop_guard"
	}
	return who.XUID, ""
}

// answerLobby writes the player's waiting marker and XUID record, forwards the
// offer to the lobby's Geyser, registers the relay session under b's server id
// (N-6) with one of the lobby's ready pods as its target (R25), and answers the
// client. It returns false, having written nothing to the client, when any
// step fails. No shadow check: the player is verified.
func (j *join) answerLobby(ctx context.Context, req *http.Request, offer []byte, b Backend, xuid string, exempt bool) bool {
	s, h := j.s, j.s.o.Lobby
	lb, ok := h.Table.Waiting()
	off, err := ParseSDP(string(offer))
	if !ok || err != nil {
		j.lobbyFallback(b, "dial")
		return false
	}
	host := normalizeHost(req.Host)
	if j.localPort != s.o.SignalPort {
		host = "" // a legacy pool-port join (contract C1)
	}
	rec := botguard.XUIDRecord{ServerID: b.ServerID, Host: host, Source: j.src.String()}
	if err := h.Store.PutWaitingMarkerAndRecord(ctx, b.ServerID, botguard.BedrockPlayerKey(xuid), xuid, rec); err != nil {
		j.lobbyFallback(b, "store_error")
		return false
	}
	// From here a failure cuts the marker and the record to their 30 s grace
	// (off the join's path), as at a session's end. The loop-guard hop stays
	// counted: the store has no call that gives it back.
	fail := func(err error) bool {
		logrus.WithError(err).WithField("serverId", b.ServerID).Warn("nethernet: waiting lobby refused the join: today's behaviour")
		j.lobbyFallback(b, "dial")
		go func() {
			_ = h.Store.EndLobbyKeys(context.Background(), b.ServerID, botguard.BedrockPlayerKey(xuid), xuid)
		}()
		return false
	}
	resp, answer, err := s.forward(ctx, Backend{ServerID: b.ServerID, Addr: lb.Signal}, req, "", offer)
	if err != nil {
		return fail(err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fail(errors.New("geyser answered " + resp.Status))
	}
	ans, err := ParseSDP(string(answer))
	if err != nil {
		return fail(err)
	}
	var to netip.AddrPort
	for _, ip := range lb.PodIPs {
		if t, err := PickRelayTarget(ans.Candidates, ip); err == nil {
			to = t
			break
		}
	}
	if !to.IsValid() {
		return fail(errors.New("no answer candidate at a lobby pod"))
	}
	rewritten, err := RewriteAnswer(string(answer), s.o.PublicAddr)
	if err != nil {
		return fail(err)
	}
	err = s.o.Relay.Register(ctx, ans.IceUfrag+":"+off.IceUfrag, Session{
		ServerID: b.ServerID, Target: to, IcePwd: ans.IcePwd, SignalIP: j.src, SignalIPTrusted: j.trusted,
		Lobby: true, XUID: xuid, Exempt: exempt,
	})
	if err != nil {
		return fail(err)
	}
	h.Metrics.Routes.WithLabelValues("waiting").Inc()
	j.reply(http.StatusOK, resp.Header, []byte(rewritten), "answered")
	return true
}

// wakeBehind fires today's wake for a lobby-name join of a server that is not
// ready (N-2: the router wakes as on the server's own host), off the join's
// path, under the same per-player wake limit and backoff cache.
func (s *SignalServer) wakeBehind(b Backend, who Identity) {
	if b.LegacyPort <= 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.o.WakeHold)
	defer cancel()
	if s.ready(ctx, b) {
		return
	}
	res, cached, limited, err := s.callWake(ctx, b, who)
	logrus.WithError(err).WithFields(logrus.Fields{"serverId": b.ServerID, "woken": res.Woken, "booting": res.Booting,
		"cached": cached, "limited": limited}).Info("nethernet: wake behind a lobby-name join")
}
