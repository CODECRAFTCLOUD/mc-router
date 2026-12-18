package botguard

import (
	"context"
	"encoding/json"
	"time"
)

// rejoinState is one Java rejoin challenge on one server, stored as JSON
// {first,last,passUntil} (unix ms). rj:<server_id>:<source> holds the source's
// pass, and the wait of attempts with no Login Start name;
// rjn:<server_id>:<source>:<name> holds the wait of one name (no pass).
type rejoinState struct {
	First     int64 `json:"first"`
	Last      int64 `json:"last"`
	PassUntil int64 `json:"passUntil"`
}

// maxRejoinName is the protocol's limit on a player name; a longer name is
// cut, so an attacker's name cannot grow the keys.
const maxRejoinName = 16

// Rejoin runs the challenge for one join attempt while the server is under
// attack (owner, 2026-12-10, readiness review B1). The wait is per Login Start
// name within the source: only a retry under the same name inside 5 s restarts
// it, and any name that waited 5 s passes and opens the whole source for 10
// minutes. A transfer (intent 3) carries a Login Start name like a login;
// name "" (a truncated or empty Login Start) waits on the source alone. A pass in the
// local cache or in the store counts, because the relay can send the retry to
// another replica. The decision uses the local state and the store read; the
// store write is asynchronous. A read error passes (fails open).
func (s *Store) Rejoin(ctx context.Context, serverID, source, name string, now time.Time) (pass bool, err error) {
	key := "rj:" + serverID + ":" + source
	wkey := key // the wait's key
	if name != "" {
		wkey = "rjn:" + serverID + ":" + source + ":" + name[:min(len(name), maxRejoinName)]
	}
	ms := now.UnixMilli()
	s.mu.Lock()
	src, st := s.rj[key], s.rj[wkey]
	s.mu.Unlock()
	if src.PassUntil > ms {
		return true, nil
	}

	keys := []string{key}
	if wkey != key {
		keys = append(keys, wkey)
	}
	vs, err := s.mget(ctx, "rejoin", keys)
	if err != nil {
		return true, err
	}
	if remote, ok := decodeRejoin(vs[0]); ok {
		if remote.PassUntil > ms { // a pass another replica wrote: honour it, never overwrite it
			s.remember(key, remote, now)
			return true, nil
		}
		if remote.Last > src.Last {
			src = remote // the most recent attempt wins, from either replica
		}
	}
	if wkey == key {
		st = src
	} else if remote, ok := decodeRejoin(vs[1]); ok && remote.Last > st.Last {
		st = remote
	}

	switch {
	case st.First == 0 || ms-st.First > rejoinWindow.Milliseconds():
		st = rejoinState{First: ms, Last: ms}
	case ms-st.Last < rejoinWait.Milliseconds():
		st.Last = ms // a retry inside the wait restarts it
	default:
		pass = true
	}

	ttl := rejoinWindow
	if pass { // the pass is the source's, whichever wait earned it
		if wkey == key {
			src = st
		}
		src.PassUntil = ms + rejoinPass.Milliseconds()
		wkey, st, ttl = key, src, rejoinPass
	}
	s.remember(wkey, st, now)
	v, _ := json.Marshal(st)
	s.writes.Add(1)
	go func() {
		defer s.writes.Done()
		_ = s.setAll(context.WithoutCancel(ctx), "rejoin", map[string][]byte{wkey: v}, ttl)
	}()
	return pass, nil
}

// rejoinPassRead is RejoinPassHeld's store op; on its error the caller runs
// today's challenge (and grants no lobby exemption).
const rejoinPassRead = "rejoin_pass_read"

// RejoinPassHeld reports whether source holds a rejoin pass on serverID (one
// the challenge earned or the API's bot-lobby pass wrote): the local cache,
// then the store, whose pass it caches as Rejoin does. It never writes to the
// store. Unlike Rejoin it does not fail open: on a store error it answers
// (false, err) and the caller decides.
func (s *Store) RejoinPassHeld(ctx context.Context, serverID, source string, now time.Time) (bool, error) {
	key := "rj:" + serverID + ":" + source
	ms := now.UnixMilli()
	s.mu.Lock()
	local := s.rj[key]
	s.mu.Unlock()
	if local.PassUntil > ms {
		return true, nil
	}
	vs, err := s.mget(ctx, rejoinPassRead, []string{key})
	if err != nil {
		return false, err
	}
	remote, ok := decodeRejoin(vs[0])
	if !ok || remote.PassUntil <= ms {
		return false, nil
	}
	s.remember(key, remote, now)
	return true, nil
}

func decodeRejoin(v any) (st rejoinState, ok bool) {
	raw, ok := v.(string)
	return st, ok && json.Unmarshal([]byte(raw), &st) == nil
}

func (s *Store) remember(key string, st rejoinState, now time.Time) {
	s.mu.Lock()
	s.sweepLocked(now)
	s.rj[key] = st
	s.rjPeak = max(s.rjPeak, len(s.rj))
	s.mu.Unlock()
}
