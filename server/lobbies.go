package server

import (
	"net/netip"
	"sync"

	"github.com/itzg/mc-router/lobby"
	core "k8s.io/api/core/v1"
)

// Lobbies finds the two lobby Services by name (contract C3) and keeps each
// one's ClusterIP and "minecraft" port. It reads no annotation, so it never
// makes a lobby Service a player route.
type Lobbies struct {
	kinds map[string]string // Service name → "waiting" | "bot"

	mu    sync.RWMutex
	addrs map[string]netip.AddrPort // kind → address
}

func NewLobbies(waitingService, botService string) *Lobbies {
	return &Lobbies{kinds: map[string]string{waitingService: "waiting", botService: "bot"},
		addrs: map[string]netip.AddrPort{}}
}

// Addr returns the lobby's ClusterIP:port; kind is "waiting" or "bot".
func (l *Lobbies) Addr(kind string) (netip.AddrPort, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	a, ok := l.addrs[kind]
	return a, ok
}

// observe records a lobby Service as added or updated; one without a usable
// ClusterIP or "minecraft" port is not found.
func (l *Lobbies) observe(obj any) {
	svc, ok := obj.(*core.Service)
	if !ok {
		return
	}
	kind, ok := l.kinds[svc.Name]
	if !ok {
		return
	}
	var port uint16
	for _, p := range svc.Spec.Ports {
		if p.Name == "minecraft" {
			port = uint16(p.Port)
		}
	}
	ip, err := netip.ParseAddr(svc.Spec.ClusterIP)
	l.mu.Lock()
	defer l.mu.Unlock()
	if err != nil || port == 0 {
		delete(l.addrs, kind)
		return
	}
	l.addrs[kind] = netip.AddrPortFrom(ip, port)
}

// forget drops a deleted lobby Service.
func (l *Lobbies) forget(obj any) {
	svc, ok := obj.(*core.Service)
	if !ok {
		return
	}
	if kind, ok := l.kinds[svc.Name]; ok {
		l.mu.Lock()
		delete(l.addrs, kind)
		l.mu.Unlock()
	}
}

// target is lobby kind's health-check target; false while its Service is not found.
func (l *Lobbies) target(kind string) func() (lobby.Target, bool) {
	return func() (lobby.Target, bool) {
		a, ok := l.Addr(kind)
		return lobby.Target{JavaAddr: a}, ok
	}
}
