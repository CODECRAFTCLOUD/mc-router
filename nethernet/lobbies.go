package nethernet

import (
	"net/netip"
	"sync"

	"github.com/itzg/mc-router/botguard"
	"github.com/itzg/mc-router/lobby"
)

// The lobby Service's port names (contract C3, ruling C1).
const (
	lobbyJavaPortName   = "minecraft" // TCP 25565, the waiting-lobby Velocity
	lobbySignalPortName = "geyser"    // TCP 19132, Geyser's NetherNet signaling
)

// LobbyBackend is the waiting lobby as its Service shows it: the Velocity's
// Java port and Geyser's signaling port on the ClusterIP, and the IPv4
// addresses of its ready pods, the only valid relay targets (R25). PodIPs is
// shared and read-only, as Backend.PodIPs is.
type LobbyBackend struct {
	Java, Signal netip.AddrPort
	PodIPs       []netip.Addr
}

// LobbyTable holds the waiting lobby, kept by WatchServices. The zero value
// is an empty table.
type LobbyTable struct {
	mu      sync.RWMutex
	waiting LobbyBackend
	ok      bool
}

// Waiting returns the waiting lobby; false while its Service is missing or
// lacks either port.
func (t *LobbyTable) Waiting() (LobbyBackend, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.waiting, t.ok
}

func (t *LobbyTable) set(b LobbyBackend, ok bool) {
	t.mu.Lock()
	t.waiting, t.ok = b, ok
	t.mu.Unlock()
}

// LobbyHooks wire the Bedrock waiting lobby into the signal server; nil (no
// router state store) is no lobby work at all, every join as today.
type LobbyHooks struct {
	Store    *botguard.Store
	Metrics  *lobby.Metrics
	Settings func() botguard.LobbySettings // the settings key's lobby object, as last read
	Table    *LobbyTable
	Healthy  func() bool // the waiting lobby's health checker
}
