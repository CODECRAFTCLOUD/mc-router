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
