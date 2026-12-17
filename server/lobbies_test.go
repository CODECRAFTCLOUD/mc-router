package server

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	v1 "k8s.io/api/core/v1"
)

// lobbyService is a Service with one port named portName and the given ClusterIP.
func lobbyService(name, clusterIP, portName string, port int32, ann map[string]string) *v1.Service {
	s := &v1.Service{}
	s.Name, s.Namespace, s.Annotations = name, "game", ann
	s.Spec.ClusterIP = clusterIP
	s.Spec.Ports = []v1.ServicePort{{Name: "geyser", Port: 19132}, {Name: portName, Port: port}}
	return s
}

func TestLobbyServiceFoundByName(t *testing.T) {
	l := NewLobbies("uniz-lobby-velocity", "uniz-lobby-bot-velocity")
	routes := NewRoutes(t.Context())
	w := &K8sWatcher{routesHandler: routes, mappings: map[string]string{}, lobbies: l}

	_, ok := l.Addr("waiting")
	assert.False(t, ok, "nothing seen yet")

	w.handleAdd(lobbyService("uniz-lobby-velocity", "10.96.0.9", "minecraft", 25565, nil))
	w.handleAdd(lobbyService("uniz-lobby-bot-velocity", "10.96.0.10", "minecraft", 25565, nil))
	got, ok := l.Addr("waiting")
	assert.True(t, ok)
	assert.Equal(t, netip.MustParseAddrPort("10.96.0.9:25565"), got)
	got, ok = l.Addr("bot")
	assert.True(t, ok)
	assert.Equal(t, netip.MustParseAddrPort("10.96.0.10:25565"), got)
	assert.Empty(t, routes.GetMappings(), "a lobby Service is no player route")

	t.Run("the old draft name is ignored", func(t *testing.T) {
		l := NewLobbies("uniz-lobby-velocity", "uniz-lobby-bot-velocity")
		w := &K8sWatcher{routesHandler: NewRoutes(t.Context()), mappings: map[string]string{}, lobbies: l}
		w.handleAdd(lobbyService("lobby-waiting", "10.96.0.9", "minecraft", 25565, nil))
		_, ok := l.Addr("waiting")
		assert.False(t, ok)
	})

	t.Run("no minecraft port or no ClusterIP: not found", func(t *testing.T) {
		l := NewLobbies("uniz-lobby-velocity", "uniz-lobby-bot-velocity")
		w := &K8sWatcher{routesHandler: NewRoutes(t.Context()), mappings: map[string]string{}, lobbies: l}
		w.handleAdd(lobbyService("uniz-lobby-velocity", "10.96.0.9", "other", 25565, nil))
		w.handleAdd(lobbyService("uniz-lobby-bot-velocity", "None", "minecraft", 25565, nil))
		_, ok := l.Addr("waiting")
		assert.False(t, ok)
		_, ok = l.Addr("bot")
		assert.False(t, ok)
	})

	t.Run("an update moves it, a delete forgets it", func(t *testing.T) {
		w.handleUpdate(lobbyService("uniz-lobby-velocity", "10.96.0.9", "minecraft", 25565, nil),
			lobbyService("uniz-lobby-velocity", "10.96.0.11", "minecraft", 25566, nil))
		got, ok := l.Addr("waiting")
		assert.True(t, ok)
		assert.Equal(t, netip.MustParseAddrPort("10.96.0.11:25566"), got)

		w.handleDelete(lobbyService("uniz-lobby-velocity", "10.96.0.11", "minecraft", 25566, nil))
		_, ok = l.Addr("waiting")
		assert.False(t, ok)
		_, ok = l.Addr("bot")
		assert.True(t, ok, "the other lobby stays")
	})

	// The registry ignores annotations: a lobby Service found by name gives the
	// lobby address, and any route from its annotations comes only from the
	// ordinary route watcher (part 3 keeps lobby Services unannotated, R4-m11).
	t.Run("annotations change nothing in the registry", func(t *testing.T) {
		l := NewLobbies("uniz-lobby-velocity", "uniz-lobby-bot-velocity")
		l.observe(lobbyService("uniz-lobby-velocity", "10.96.0.9", "minecraft", 25565,
			map[string]string{AnnotationExternalServerName: "lobby.example.test", AnnotationWaitingLobby: "on"}))
		got, ok := l.Addr("waiting")
		assert.True(t, ok)
		assert.Equal(t, netip.MustParseAddrPort("10.96.0.9:25565"), got)
	})
}
