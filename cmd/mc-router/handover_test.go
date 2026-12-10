//go:build linux

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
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
	switch os.Getenv("ZD_TEST_CHILD") {
	case "hold":
		holdChild()
	case "sleep": // a next process that does nothing until it is killed
		time.Sleep(time.Minute)
		os.Exit(0)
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

// F2 re-review N1: an abort rewrites the pidfile with this process's pid. The next
// process writes its own right after its done ack, and may die before this one takes
// that ack in; the pidfile must not keep naming the dead one.
func TestAbortRewritesThePidfile(t *testing.T) {
	s, cfg := testServer(t)
	t.Setenv("ZD_TEST_CHILD", "hold")
	testHook = func(at string, h *handoverOut) {
		if at == "after-stop" {
			require.NoError(t, os.WriteFile(cfg.HandoverPidfile, []byte("999999"), 0o644)) // as the next process does
			h.abort(errors.New("forced"))
		}
	}
	t.Cleanup(func() { testHook = nil })

	require.ErrorContains(t, runHandover(t.Context(), s, cfg), "forced")
	b, err := os.ReadFile(cfg.HandoverPidfile)
	require.NoError(t, err)
	assert.Equal(t, strconv.Itoa(os.Getpid()), strings.TrimSpace(string(b)))
}

// F2 re-review N2: killChild kills the next process before this end of the socket
// closes; the other order lets the next process take the EOF for this process's death
// and serve on its own.
func TestKillChildKillsBeforeTheSocketCloses(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	conn, err := handover.NewConn(os.NewFile(uintptr(fds[0]), "old"))
	require.NoError(t, err)
	peer, err := net.FileConn(os.NewFile(uintptr(fds[1]), "next"))
	require.NoError(t, err)
	defer peer.Close()
	self, err := os.Executable()
	require.NoError(t, err)
	proc, err := os.StartProcess(self, []string{self, "-test.run=^$"},
		&os.ProcAttr{Env: append(os.Environ(), "ZD_TEST_CHILD=sleep"), Files: []*os.File{nil, os.Stdout, os.Stderr}})
	require.NoError(t, err)
	defer proc.Kill()

	// killProc waits for exited, which this test closes only after looking at the socket
	h := &handoverOut{conn: conn, proc: proc, exited: make(chan struct{})}
	done := make(chan struct{})
	go func() { h.killChild(); close(done) }()
	require.Eventually(t, func() bool { return procState(proc.Pid) == "Z" }, 5*time.Second, 5*time.Millisecond,
		"the next process was not killed")
	_ = peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, err = peer.Read(make([]byte, 1))
	var ne net.Error
	require.ErrorAs(t, err, &ne, "the socket closed before the next process was dead: %v", err)
	assert.True(t, ne.Timeout(), "the socket closed before the next process was dead: %v", err)

	close(h.exited)
	<-done
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	_, err = peer.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF, "killChild did not close the socket")
	assert.Empty(t, procState(proc.Pid), "killChild did not reap the next process")
}

// procState is the state letter in /proc/<pid>/stat; "" when there is no such process.
func procState(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ""
	}
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

// R1 review I5: as PID 1 (an image with no supervisor) a handover's os.Exit(0) would
// end the PID namespace and drop every player, so the router refuses it.
func TestHandoverRefusedAsPid1(t *testing.T) {
	s, cfg := testServer(t)
	cfg.HandoverNext = filepath.Join(t.TempDir(), "never-started")
	getpid = func() int { return 1 }
	t.Cleanup(func() { getpid = os.Getpid })

	err := runHandover(t.Context(), s, cfg)
	require.EqualError(t, err, "pid1")
	b, rerr := os.ReadFile(cfg.HandoverResult)
	require.NoError(t, rerr)
	assert.Contains(t, string(b), "abort at=")
	assert.Contains(t, string(b), "reason=pid1")
}
