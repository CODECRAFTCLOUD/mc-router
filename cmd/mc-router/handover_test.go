//go:build linux

package main

import (
	"errors"
	"flag"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/itzg/go-flagsfiller"
	"github.com/itzg/mc-router/handover"
	"github.com/itzg/mc-router/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The test binary also runs as the next process of a handover, picked by ZD_TEST_CHILD.
func TestMain(m *testing.M) {
	if os.Getenv("ZD_TEST_CHILD") == "hold" {
		holdChild()
	}
	os.Exit(m.Run())
}

// holdChild says ready, then takes whatever comes and serves nothing until it is killed.
func holdChild() {
	conn, err := handover.NewConn(os.NewFile(3, "handover"))
	if err != nil {
		os.Exit(2)
	}
	if _, _, err := exchangeHello(conn); err != nil {
		os.Exit(2)
	}
	_ = conn.SendReady()
	for {
		if _, err := conn.Next(); err != nil {
			os.Exit(0)
		}
		conn.Discard()
	}
}

// testServer runs a router in routes-file mode whose --handover-next is this test binary.
func testServer(t *testing.T) (*server.Server, *CliConfig) {
	t.Helper()
	var cfg CliConfig
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	require.NoError(t, flagsfiller.New().Fill(fs, &cfg))
	dir := t.TempDir()
	routes := filepath.Join(dir, "routes.json")
	require.NoError(t, os.WriteFile(routes, []byte(`{"mappings":{}}`), 0o644))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	api := ln.Addr().String()
	_ = ln.Close()
	self, err := os.Executable()
	require.NoError(t, err)
	require.NoError(t, fs.Parse([]string{"--port=0", "--api-binding=" + api, "--routes-config=" + routes,
		"--handover-next=" + self, "--handover-pidfile=" + filepath.Join(dir, "router.pid"),
		"--handover-result=" + filepath.Join(dir, "handover.result")}))
	s, err := server.NewServer(t.Context(), &cfg.ServerConfig)
	require.NoError(t, err)
	go s.Run()
	require.Eventually(t, func() bool {
		f, err := s.Connector().ListenerFile()
		if err == nil {
			_ = f.Close()
		}
		return err == nil
	}, 5*time.Second, 10*time.Millisecond, "the router never accepted")
	return s, &cfg
}

func apiAnswers(addr string) bool {
	c := http.Client{Timeout: 200 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := c.Get("http://" + addr + "/routes")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// F2 review I3: an abort that lands just before or just after the step that stops
// accepting and shuts the API down still ends with the API served.
func TestAbortAroundTheStopStepLeavesTheApiServing(t *testing.T) {
	for _, step := range []string{"before-stop", "after-stop"} {
		t.Run(step, func(t *testing.T) {
			s, cfg := testServer(t)
			t.Setenv("ZD_TEST_CHILD", "hold")
			testHook = func(at string, h *handoverOut) {
				if at == step {
					h.abort(errors.New("forced at " + at))
				}
			}
			t.Cleanup(func() { testHook = nil })

			err := runHandover(t.Context(), s, cfg)
			require.ErrorContains(t, err, "forced at "+step)
			assert.Eventually(t, func() bool { return apiAnswers(cfg.ServerConfig.ApiBinding) }, time.Second, 20*time.Millisecond,
				"the API is not served after the abort")
			result, err := os.ReadFile(cfg.HandoverResult)
			require.NoError(t, err, "no handover result written")
			assert.Regexp(t, `^abort at=\d+ reason=forced at `+step, string(result))
		})
	}
}
