//go:build linux

package server

import (
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func getRoutes(t *testing.T, addr string) {
	t.Helper()
	client := http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + addr + "/routes")
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

// The handover's API path: serve on a given listener, hand a dup of it on, shut the
// first server down, and serve again from the dup on the same port.
func TestStartApiServerOnAndItsListenerDup(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	api, err := StartApiServerOn(t.Context(), ln, NewRoutes(t.Context()), nil, nil)
	require.NoError(t, err)
	addr := api.GetAddr()
	getRoutes(t, addr)

	f, err := api.ListenerFile()
	require.NoError(t, err)
	require.NoError(t, api.Shutdown(t.Context()))
	ln2, err := net.FileListener(f)
	require.NoError(t, err)
	_ = f.Close()
	api2, err := StartApiServerOn(t.Context(), ln2, NewRoutes(t.Context()), nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = api2.Shutdown(t.Context()) })
	require.Equal(t, addr, api2.GetAddr())
	getRoutes(t, addr)
}

// F2 review M1: a handover's abort serves the API again on one goroutine while the
// signal loop reads Api() on another.
func TestServeApiAndApiDoNotRace(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	f, err := ln.(*net.TCPListener).File()
	require.NoError(t, err)
	_ = ln.Close()
	s := &Server{ctx: t.Context(), routes: NewRoutes(t.Context())}
	done := make(chan error, 1)
	go func() { done <- s.ServeApi(f) }()
	for s.Api() == nil {
		select {
		case err := <-done:
			require.NoError(t, err)
			require.NotNil(t, s.Api())
			getRoutes(t, s.Api().GetAddr())
			return
		default:
		}
	}
	require.NoError(t, <-done)
	getRoutes(t, s.Api().GetAddr())
}
