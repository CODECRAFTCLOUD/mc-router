package server

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/itzg/mc-router/mcproto"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/tools/cache"
)

func TestNewServerDynamicProxyProtocolConflicts(t *testing.T) {
	tests := []struct {
		name   string
		config Config
	}{
		{
			name:   "with receive proxy protocol",
			config: Config{DynamicProxyProtocol: true, ReceiveProxyProtocol: true},
		},
		{
			name:   "with use proxy protocol",
			config: Config{DynamicProxyProtocol: true, UseProxyProtocol: true},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewServer(t.Context(), &test.config)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "--dynamic-proxy-protocol")
		})
	}
}

func TestReadyWaitsForInformersAndBotSettings(t *testing.T) {
	var synced atomic.Bool
	settings := make(chan struct{})
	ready := waitReady(t.Context(), []cache.InformerSynced{synced.Load}, settings)
	closed := func(d time.Duration) bool {
		select {
		case <-ready:
			return true
		case <-time.After(d):
			return false
		}
	}
	assert.False(t, closed(300*time.Millisecond), "informers not synced")
	synced.Store(true)
	assert.False(t, closed(300*time.Millisecond), "bot settings not loaded")
	close(settings)
	assert.True(t, closed(5*time.Second))

	assert.True(t, func() bool {
		select {
		case <-waitReady(t.Context(), nil, nil):
			return true
		case <-time.After(5 * time.Second):
			return false
		}
	}(), "nothing to wait for: ready at once")
}

// series returns the value of the one series of name whose labels include
// want, and whether there is one.
func series(t *testing.T, reg *prometheus.Registry, name string, want map[string]string) (float64, bool) {
	t.Helper()
	mfs, err := reg.Gather()
	require.NoError(t, err)
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
	next:
		for _, m := range mf.GetMetric() {
			got := map[string]string{}
			for _, lp := range m.GetLabel() {
				got[lp.GetName()] = lp.GetValue()
			}
			for k, v := range want {
				if got[k] != v {
					continue next
				}
			}
			return m.GetGauge().GetValue(), true
		}
	}
	return 0, false
}

func TestLobbyWiringInertWithoutSettings(t *testing.T) {
	mr := miniredis.RunT(t)
	reg := prometheus.NewRegistry()
	s, err := newServer(t.Context(), &Config{BotStoreAddr: mr.Addr(), NodeName: "n", BotK: 6, BotFloor: 5,
		LobbyWaitingService: "uniz-lobby-velocity", LobbyBotService: "uniz-lobby-bot-velocity"}, false, reg)
	require.NoError(t, err)
	select {
	case <-s.guard.SettingsLoaded():
	case <-time.After(5 * time.Second):
		t.Fatal("the settings poll did not run")
	}

	for _, l := range []string{"waiting", "bot"} {
		v, ok := series(t, reg, "mc_router_lobby_switch", map[string]string{"lobby": l})
		assert.True(t, ok, l)
		assert.Equal(t, 0.0, v, l)
		v, ok = series(t, reg, "lobby_healthy", map[string]string{"router": "mc-router", "lobby": l})
		assert.True(t, ok, l)
		assert.Equal(t, 0.0, v, l)
	}

	// a join to an annotated asleep route gets today's wake kick
	woke := make(chan struct{}, 1)
	s.routes.CreateMapping("mc.example.com", "127.0.0.1:1", NewK8sScalingTarget("game", "mc-abc123"),
		func(context.Context) (string, error) { woke <- struct{}{}; return "", nil }, nil, "", "")
	s.routes.SetLobby("mc.example.com", "on", false)
	ln, err := s.connector.createListener("127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go s.connector.acceptConnections(ln, 0)
	conn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, writeTestPacket(conn, 0x00, func(w io.Writer) {
		_ = mcproto.WriteVarInt(w, 772)
		_ = mcproto.WriteString(w, "mc.example.com")
		_, _ = w.Write([]byte{0x63, 0xdd})
		_ = mcproto.WriteVarInt(w, 2)
	}))
	require.NoError(t, writeTestPacket(conn, 0x00, func(w io.Writer) {
		_ = mcproto.WriteString(w, "steve")
		_, _ = w.Write(make([]byte, 16))
	}))
	assert.Contains(t, reply(conn), "➜ กำลังเปิดเซิร์ฟ")
	select {
	case <-woke:
	case <-time.After(2 * time.Second):
		t.Fatal("not woken")
	}

	// the switch gauge follows the settings key
	require.NoError(t, mr.Set("settings", `{"lobby":{"javaWaiting":true,"javaMaxProtocol":774}}`))
	require.NoError(t, s.guard.Reload(t.Context()))
	v, _ := series(t, reg, "mc_router_lobby_switch", map[string]string{"lobby": "waiting"})
	assert.Equal(t, 1.0, v)
	v, _ = series(t, reg, "mc_router_lobby_switch", map[string]string{"lobby": "bot"})
	assert.Equal(t, 0.0, v)
}

func TestNoLobbyWithoutBotStore(t *testing.T) {
	reg := prometheus.NewRegistry()
	s, err := newServer(t.Context(), &Config{LobbyWaitingService: "uniz-lobby-velocity",
		LobbyBotService: "uniz-lobby-bot-velocity"}, false, reg)
	require.NoError(t, err)
	assert.Nil(t, s.connector.lobby, "no lobby routing and no checker")
	mfs, err := reg.Gather()
	require.NoError(t, err)
	for _, mf := range mfs {
		assert.NotContains(t, mf.GetName(), "lobby")
	}
}
