package nethernet

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// Session is what the relay needs to forward one join: where BDS listens and
// the ICE password that signs the client's connectivity checks. Stored as the
// spec 6.5 JSON {serverId, target, icePwd}, plus signalIp, signalIpTrusted and
// createdAt.
type Session struct {
	ServerID string         `json:"serverId"`
	Target   netip.AddrPort `json:"target"`
	IcePwd   string         `json:"icePwd"`
	SignalIP netip.Addr     `json:"signalIp"` // the player IP that POSTed the offer
	// SignalIPTrusted (Ruling R36) is true when SignalIP is the player's own
	// address: the PROXY v2 source when the header came from a trusted proxy, or
	// the TCP peer when that peer is not a trusted proxy (a direct client). It is
	// false on the legacy listeners, where every player arrives from the relay's
	// address, and when a trusted proxy connects without a PROXY header. Only
	// trusted sessions count against the per-IP cap.
	SignalIPTrusted bool `json:"signalIpTrusted"`
	// CreatedAt is set by Relay.Register (UTC) and travels with the session, so
	// HardReap measures from the first signal on every replica that adopts it.
	CreatedAt time.Time `json:"createdAt"`
	// Lobby marks a waiting-lobby session, counted under ServerID, the server
	// the player waits for (spec N-6); XUID is the verified player's. Exempt:
	// a failure of this session is never written to the failure memory (it
	// followed the lobby's own transfer, ruling M14).
	// Reached is set once the lobby sent the client lobbyReachedBytesBedrock,
	// and published at once, so a replica that adopts the session later starts
	// its copy reached. A copy's end is judged on the separate reached flag
	// (Registry.MarkReached), which another copy's refresh cannot clear.
	Lobby   bool   `json:"lobby,omitempty"`
	XUID    string `json:"xuid,omitempty"`
	Reached bool   `json:"reached,omitempty"`
	Exempt  bool   `json:"exempt,omitempty"`
}

// Registry maps an ICE ufrag pair ("serverUfrag:clientUfrag") to its Session
// and a client UDP address to its pair.
type Registry interface {
	PutSession(ctx context.Context, pair string, s Session, ttl time.Duration) error
	GetSession(ctx context.Context, pair string) (Session, bool, error)
	BindClient(ctx context.Context, client netip.AddrPort, pair string, ttl time.Duration) error
	LookupClient(ctx context.Context, client netip.AddrPort) (string, bool, error)
	DeleteClient(ctx context.Context, client netip.AddrPort) error
	// MarkReached sets the pair's reached flag for ttl. The flag is a key of
	// its own: no session write overwrites or clears it.
	MarkReached(ctx context.Context, pair string, ttl time.Duration) error
	Reached(ctx context.Context, pair string) (bool, error)
}

type memEntry[T any] struct {
	v       T
	expires time.Time
}

type memoryRegistry struct {
	now      func() time.Time
	mu       sync.Mutex
	sessions map[string]memEntry[Session]
	clients  map[netip.AddrPort]memEntry[string]
	reached  map[string]time.Time // pair -> expiry
}

func NewMemoryRegistry() Registry { return newMemoryRegistry(time.Now) }

func newMemoryRegistry(now func() time.Time) *memoryRegistry {
	return &memoryRegistry{now: now, sessions: map[string]memEntry[Session]{}, clients: map[netip.AddrPort]memEntry[string]{}, reached: map[string]time.Time{}}
}

// sweep drops expired entries so pairs that never bind do not pile up. Callers hold mu.
func (m *memoryRegistry) sweep(now time.Time) {
	for k, e := range m.sessions {
		if !now.Before(e.expires) {
			delete(m.sessions, k)
		}
	}
	for k, e := range m.clients {
		if !now.Before(e.expires) {
			delete(m.clients, k)
		}
	}
	for k, exp := range m.reached {
		if !now.Before(exp) {
			delete(m.reached, k)
		}
	}
}

func (m *memoryRegistry) PutSession(_ context.Context, pair string, s Session, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.sweep(now)
	m.sessions[pair] = memEntry[Session]{s, now.Add(ttl)}
	return nil
}

func (m *memoryRegistry) GetSession(_ context.Context, pair string) (Session, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.sessions[pair]
	if !ok || !m.now().Before(e.expires) {
		return Session{}, false, nil
	}
	return e.v, true, nil
}

func (m *memoryRegistry) BindClient(_ context.Context, client netip.AddrPort, pair string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.sweep(now)
	m.clients[client] = memEntry[string]{pair, now.Add(ttl)}
	return nil
}

func (m *memoryRegistry) LookupClient(_ context.Context, client netip.AddrPort) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.clients[client]
	if !ok || !m.now().Before(e.expires) {
		return "", false, nil
	}
	return e.v, true, nil
}

func (m *memoryRegistry) DeleteClient(_ context.Context, client netip.AddrPort) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.clients, client)
	return nil
}

func (m *memoryRegistry) MarkReached(_ context.Context, pair string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.sweep(now)
	m.reached[pair] = now.Add(ttl)
	return nil
}

func (m *memoryRegistry) Reached(_ context.Context, pair string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	exp, ok := m.reached[pair]
	return ok && m.now().Before(exp), nil
}

type redisRegistry struct{ c *redis.Client }

// NewRedisRegistry shares sessions across router replicas: keys nn:sess:<pair>
// (JSON Session), nn:client:<ip:port> (pair) and nn:reached:<pair> (the
// reached flag), each with a TTL. The client
// must set ContextTimeoutEnabled: without it go-redis ignores context deadlines
// and a hung server holds every call for ReadTimeout (5 s by default).
func NewRedisRegistry(c *redis.Client) (Registry, error) {
	if !c.Options().ContextTimeoutEnabled {
		return nil, errors.New("nethernet: the redis client must set ContextTimeoutEnabled")
	}
	return &redisRegistry{c}, nil
}

func (r *redisRegistry) PutSession(ctx context.Context, pair string, s Session, ttl time.Duration) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return r.c.Set(ctx, "nn:sess:"+pair, b, ttl).Err()
}

func (r *redisRegistry) GetSession(ctx context.Context, pair string) (Session, bool, error) {
	b, err := r.c.Get(ctx, "nn:sess:"+pair).Bytes()
	if errors.Is(err, redis.Nil) {
		return Session{}, false, nil
	}
	if err != nil {
		return Session{}, false, err
	}
	var s Session
	if err := json.Unmarshal(b, &s); err != nil {
		return Session{}, false, err
	}
	return s, true, nil
}

func (r *redisRegistry) BindClient(ctx context.Context, client netip.AddrPort, pair string, ttl time.Duration) error {
	return r.c.Set(ctx, "nn:client:"+client.String(), pair, ttl).Err()
}

func (r *redisRegistry) LookupClient(ctx context.Context, client netip.AddrPort) (string, bool, error) {
	pair, err := r.c.Get(ctx, "nn:client:"+client.String()).Result()
	if errors.Is(err, redis.Nil) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return pair, true, nil
}

func (r *redisRegistry) DeleteClient(ctx context.Context, client netip.AddrPort) error {
	return r.c.Del(ctx, "nn:client:"+client.String()).Err()
}

func (r *redisRegistry) MarkReached(ctx context.Context, pair string, ttl time.Duration) error {
	return r.c.Set(ctx, "nn:reached:"+pair, "1", ttl).Err()
}

func (r *redisRegistry) Reached(ctx context.Context, pair string) (bool, error) {
	n, err := r.c.Exists(ctx, "nn:reached:"+pair).Result()
	return n == 1, err
}
