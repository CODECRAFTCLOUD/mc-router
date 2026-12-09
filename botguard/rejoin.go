package botguard

import (
	"context"
	"encoding/json"
	"time"
)

// rejoinState is one source's Java rejoin challenge on one server, stored as
// JSON {first,last,passUntil} (unix ms) at rj:<server_id>:<source>.
type rejoinState struct {
	First     int64 `json:"first"`
	Last      int64 `json:"last"`
	PassUntil int64 `json:"passUntil"`
}

// Rejoin runs the challenge for one join attempt while the server is under
// attack. A pass in the local cache or in the store counts, because the relay
// can send the retry to another replica. A store error passes (fails open).
func (s *Store) Rejoin(ctx context.Context, serverID, source string, now time.Time) (pass bool, err error) {
	key := "rj:" + serverID + ":" + source
	ms := now.UnixMilli()
	s.mu.Lock()
	st := s.rj[key]
	s.mu.Unlock()
	if st.PassUntil > ms {
		return true, nil
	}

	b, found, err := s.get(ctx, "rejoin", key)
	if err != nil {
		return true, err
	}
	var remote rejoinState
	if found && json.Unmarshal(b, &remote) == nil && remote.Last > st.Last {
		st = remote // the most recent attempt wins, from either replica
	}

	ttl := rejoinWindow
	switch {
	case st.PassUntil > ms: // a pass another replica wrote
		s.remember(key, st, now)
		return true, nil
	case st.First == 0 || ms-st.First > rejoinWindow.Milliseconds():
		st = rejoinState{First: ms, Last: ms}
	case ms-st.Last < rejoinWait.Milliseconds():
		st.Last = ms // a retry inside the wait restarts it
	default:
		st.PassUntil, ttl, pass = ms+rejoinPass.Milliseconds(), rejoinPass, true
	}

	s.remember(key, st, now)
	v, _ := json.Marshal(st)
	if err := s.setAll(ctx, "rejoin", map[string][]byte{key: v}, ttl); err != nil {
		return true, err
	}
	return pass, nil
}

func (s *Store) remember(key string, st rejoinState, now time.Time) {
	s.mu.Lock()
	s.sweepLocked(now)
	s.rj[key] = st
	s.mu.Unlock()
}
