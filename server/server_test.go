package server

import (
	"sync/atomic"
	"testing"
	"time"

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
