package botguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/sirupsen/logrus"
)

// The lobby keys (contract C1). <pk> is a player key: JavaPlayerKey or
// BedrockPlayerKey. Unlike the guard's own calls, a lobby caller never fails
// open: any error means no lobby route (today's behaviour), so every method
// returns the store's error as it is.

// JavaPlayerKey is a Java player's key: the source key and the Login Start
// name cut to 16 raw bytes, as the rejoin challenge cuts it.
func JavaPlayerKey(source, name string) string {
	return "j:" + source + ":" + name[:min(len(name), maxRejoinName)]
}

// ErrWaitingMarkerLost is RefreshLobbyKeys' answer when the waiting marker is
// gone (a store restart, or a refresh missed for 60 s): a refresh cannot
// restore it, so the caller counts it and can write the marker again.
var ErrWaitingMarkerLost = errors.New("botguard: the waiting marker is gone")

// BedrockPlayerKey is a Bedrock player's key: the decimal XUID.
func BedrockPlayerKey(xuid string) string { return "b:" + xuid }

// XUIDRecord is the value of lx:<xuid>, which the API reads to find a Bedrock
// player's waiting lobby. Host is the normalized join host ("" for a legacy
// pool-port join), Source the client address the router saw.
type XUIDRecord struct {
	ServerID string `json:"serverId"`
	Host     string `json:"host"`
	Source   string `json:"source"`
}

// LobbyFailed reports whether the player's lobby failure memory is set; an
// absent key is false.
func (s *Store) LobbyFailed(ctx context.Context, serverID, pk string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	n, err := s.c.Exists(ctx, "lfm:"+serverID+":"+pk).Result()
	return n > 0, s.done("lobby_failed", err)
}

// MarkLobbyFailed sets the player's failure memory for an hour. It runs when
// a session ends, off the join path.
func (s *Store) MarkLobbyFailed(ctx context.Context, serverID, pk string) error {
	ctx, cancel := context.WithTimeout(ctx, max(s.timeout, markTimeout))
	defer cancel()
	return s.done("lobby_failed_mark", s.c.Set(ctx, "lfm:"+serverID+":"+pk, "1", lobbyFailTTL).Err())
}

// LobbyLoop counts one waiting-lobby route of the player and returns the
// count in the window, which starts at the first count (EXPIRE NX: a later
// count does not extend it).
func (s *Store) LobbyLoop(ctx context.Context, serverID, pk string) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	key := "llc:" + serverID + ":" + pk
	var incr *redis.IntCmd
	_, err := s.c.Pipelined(ctx, func(p redis.Pipeliner) error {
		incr = p.Incr(ctx, key)
		p.ExpireNX(ctx, key, lobbyLoopWindow)
		return nil
	})
	if err = s.done("lobby_loop", err); err != nil {
		return 0, err
	}
	return incr.Val(), nil
}

// WaitingMarker reports whether the player holds a waiting marker.
func (s *Store) WaitingMarker(ctx context.Context, serverID, pk string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	n, err := s.c.Exists(ctx, "lwm:"+serverID+":"+pk).Result()
	return n > 0, s.done("lobby_waiting_marker", err)
}

// PutWaitingMarker writes the player's waiting marker (unix ms of the route)
// for 60 s, pinned.
func (s *Store) PutWaitingMarker(ctx context.Context, serverID, pk string, now time.Time) error {
	key := "lwm:" + serverID + ":" + pk
	return s.sticky(ctx, s.timeout, "lobby_waiting_marker_put", []string{key}, func(p redis.Pipeliner) {
		p.Set(ctx, key, now.UnixMilli(), waitingMarkerTTL)
	})
}

// PutWaitingMarkerAndRecord writes a Bedrock player's waiting marker and XUID
// record in one pipeline, both for 60 s and pinned.
func (s *Store) PutWaitingMarkerAndRecord(ctx context.Context, serverID, pk, xuid string, r XUIDRecord) error {
	rec, err := json.Marshal(r)
	if err != nil {
		return err
	}
	keys := []string{"lwm:" + serverID + ":" + pk, "lx:" + xuid}
	return s.sticky(ctx, s.timeout, "lobby_waiting_marker_put", keys, func(p redis.Pipeliner) {
		p.Set(ctx, keys[0], time.Now().UnixMilli(), waitingMarkerTTL)
		p.Set(ctx, keys[1], rec, waitingMarkerTTL)
	})
}

// RefreshLobbyKeys sets the waiting marker (and the XUID record when xuid is
// not "") back to 60 s while the lobby session is open, every
// WaitingMarkerRefresh. It re-sends STICK, because whether a later write keeps
// the sticky flag is unproven. A marker that is already gone is not
// re-created: the answer is ErrWaitingMarkerLost.
func (s *Store) RefreshLobbyKeys(ctx context.Context, serverID, pk, xuid string) error {
	keys := lobbyKeys(serverID, pk, xuid)
	var marker *redis.BoolCmd
	err := s.sticky(ctx, s.timeout, "lobby_refresh", keys, func(p redis.Pipeliner) {
		for i, k := range keys {
			if c := p.Expire(ctx, k, waitingMarkerTTL); i == 0 {
				marker = c
			}
		}
	})
	if err == nil && !marker.Val() { // EXPIRE answers 0 for a missing key
		return ErrWaitingMarkerLost
	}
	return err
}

// EndLobbyKeys lets the waiting marker (and the XUID record) expire 30 s after
// the lobby session ends, so the transfer that ends the wait still finds it.
func (s *Store) EndLobbyKeys(ctx context.Context, serverID, pk, xuid string) error {
	ctx, cancel := context.WithTimeout(ctx, max(s.timeout, markTimeout))
	defer cancel()
	_, err := s.c.Pipelined(ctx, func(p redis.Pipeliner) error {
		for _, k := range lobbyKeys(serverID, pk, xuid) {
			p.Expire(ctx, k, waitingMarkerGrace)
		}
		return nil
	})
	return s.done("lobby_end", err)
}

func lobbyKeys(serverID, pk, xuid string) []string {
	keys := []string{"lwm:" + serverID + ":" + pk}
	if xuid != "" {
		keys = append(keys, "lx:"+xuid)
	}
	return keys
}

// PutBotLobbyMarker records a bot-lobby route of (server, source, name) for 15
// minutes; the API records a bot-lobby pass only against it. Not pinned.
func (s *Store) PutBotLobbyMarker(ctx context.Context, serverID, source, name string, now time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	key := "lbm:" + serverID + ":" + source + ":" + name[:min(len(name), maxRejoinName)]
	return s.done("lobby_bot_marker", s.c.Set(ctx, key, now.UnixMilli(), botLobbyMarkerTTL).Err())
}

// BotLobbySend counts one bot-lobby route of source in now's minute (INCR
// lbr:<source>:<unix minute>, EX 120) and returns the count so far.
func (s *Store) BotLobbySend(ctx context.Context, source string, now time.Time) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	key := fmt.Sprintf("lbr:%s:%d", source, now.Unix()/60)
	var incr *redis.IntCmd
	_, err := s.c.Pipelined(ctx, func(p redis.Pipeliner) error {
		incr = p.Incr(ctx, key)
		p.Expire(ctx, key, botLobbyRateTTL)
		return nil
	})
	if err = s.done("lobby_bot_rate", err); err != nil {
		return 0, err
	}
	return incr.Val(), nil
}

// sticky runs write and then STICK on keys in one pipeline. A store without
// STICK (miniredis, a plain Redis) answers "unknown command"; that is ignored
// and logged once per Store, as the API does for the settings key. Any other
// error is the call's.
func (s *Store) sticky(ctx context.Context, budget time.Duration, op string, keys []string, write func(redis.Pipeliner)) error {
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	p := s.c.Pipeline()
	write(p)
	args := []any{"STICK"}
	for _, k := range keys {
		args = append(args, k)
	}
	stick := p.Do(ctx, args...)
	cmds, err := p.Exec(ctx)
	if err != nil && stick.Err() != nil && strings.Contains(strings.ToLower(stick.Err().Error()), "unknown command") {
		err = nil
		for _, c := range cmds {
			if c != stick && c.Err() != nil {
				err = c.Err()
				break
			}
		}
		if err == nil && s.stickLogged.CompareAndSwap(false, true) {
			logrus.WithField("keys", strings.Join(keys, ",")).
				Warn("botguard: router state store has no STICK command: the lobby keys are not pinned")
		}
	}
	return s.done(op, err)
}
