//go:build linux

package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The test binary re-runs itself as the processes under test, picked by ZD_HELPER.
func TestMain(m *testing.M) {
	if mode := os.Getenv("ZD_HELPER"); mode != "" {
		helper(mode)
		return
	}
	os.Exit(m.Run())
}

func helper(mode string) {
	self, _ := os.Executable()
	spawn := func(next string) {
		env := append(envWith("ZD_HELPER", next), fmt.Sprintf("ZD_PARENT=%d", os.Getpid()))
		_, _ = os.StartProcess(self, []string{self}, &os.ProcAttr{Env: env, Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}})
	}
	// orphaned waits until the parent that spawned this process has exited, so the
	// supervisor reaps the parent first however loaded the machine is
	orphaned := func() {
		parent := os.Getenv("ZD_PARENT")
		for fmt.Sprint(os.Getppid()) == parent {
			time.Sleep(5 * time.Millisecond)
		}
	}
	pidfile, marker := os.Getenv("ZD_PIDFILE"), os.Getenv("ZD_MARKER")
	switch mode {
	case "orphan": // like the old router after a handover: start the next one, then exit at once
		spawn("sleep-exit3")
		os.Exit(0)
	case "sleep-exit3":
		orphaned()
		time.Sleep(500 * time.Millisecond)
		os.Exit(3)
	case "orphan-term":
		spawn("term7")
		os.Exit(0)
	case "term7": // a router that records its pid and exits 7 on SIGTERM
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGTERM)
		orphaned()
		_ = os.WriteFile(pidfile, fmt.Append(nil, os.Getpid()), 0o644)
		select {
		case <-ch:
			os.Exit(7)
		case <-time.After(10 * time.Second):
			os.Exit(1)
		}
	case "usr2": // a router whose successor rewrites the pidfile on SIGUSR2
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGUSR2)
		_ = os.WriteFile(pidfile, fmt.Append(nil, os.Getpid()), 0o644)
		select {
		case <-ch:
			_ = os.WriteFile(pidfile, []byte("1"), 0o644)
			os.Exit(0)
		case <-time.After(10 * time.Second):
			os.Exit(1)
		}
	case "exit1": // a router that crashes
		os.Exit(1)
	case "fail-once": // crashes the first time, runs clean when restarted
		if _, err := os.Stat(marker); err != nil {
			_ = os.WriteFile(marker, []byte("crashed"), 0o644)
			os.Exit(1)
		}
		_ = os.WriteFile(marker, []byte("image"), 0o644)
		os.Exit(0)
	}
	os.Exit(99)
}

func envWith(k, v string) []string {
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, k+"=") {
			env = append(env, e)
		}
	}
	return append(env, k+"="+v)
}

func selfArgv(t *testing.T) []string {
	self, err := os.Executable()
	require.NoError(t, err)
	return []string{self}
}

func waitPidfile(t *testing.T, pidfile string) {
	t.Helper()
	require.Eventually(t, func() bool { _, err := readPid(pidfile); return err == nil }, 2*time.Second, 10*time.Millisecond,
		"helper never wrote the pidfile")
}

func TestSuperviseWaitsForOrphanAndReturnsItsCode(t *testing.T) {
	t.Setenv("ZD_HELPER", "orphan")
	t0 := time.Now()
	code := supervise(selfArgv(t), "", "")
	assert.GreaterOrEqual(t, time.Since(t0), 450*time.Millisecond, "returned before the orphan exited")
	assert.Equal(t, 3, code, "the orphan's code; an orphan's exit is not a router crash to restart")
}

func TestSuperviseForwardsTermToPidInPidfile(t *testing.T) {
	pidfile := filepath.Join(t.TempDir(), "router.pid")
	t.Setenv("ZD_HELPER", "orphan-term")
	t.Setenv("ZD_PIDFILE", pidfile)
	done := make(chan int, 1)
	go func() { done <- supervise(selfArgv(t), pidfile, "") }()
	waitPidfile(t, pidfile) // written once the direct child has exited, as the old router does
	time.Sleep(100 * time.Millisecond)
	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGTERM))
	select {
	case code := <-done:
		assert.Equal(t, 7, code, "the pidfile's process got SIGTERM and was not restarted")
	case <-time.After(5 * time.Second):
		t.Fatal("SIGTERM was not forwarded to the pid in the pidfile")
	}
}

func TestInstallCopiesSelfAndSignalsPidfile(t *testing.T) {
	dir := t.TempDir()
	pidfile, to, current := filepath.Join(dir, "router.pid"), filepath.Join(dir, "next"), filepath.Join(dir, "current")
	require.NoError(t, os.WriteFile(to, []byte("old binary"), 0o755)) // replaced by rename, as a running binary must be
	self := selfArgv(t)[0]
	cmd := exec.Command(self)
	cmd.Env = append(envWith("ZD_HELPER", "usr2"), "ZD_PIDFILE="+pidfile)
	require.NoError(t, cmd.Start())
	waitPidfile(t, pidfile)

	old, pid, err := install(self, to, current, pidfile, 5*time.Second)
	require.NoError(t, err)
	assert.Equal(t, cmd.Process.Pid, old)
	assert.Equal(t, 1, pid)
	require.NoError(t, cmd.Wait(), "SIGUSR2 not delivered?")
	want, _ := os.ReadFile(self)
	for _, path := range []string{to, current} {
		got, _ := os.ReadFile(path)
		assert.True(t, bytes.Equal(want, got), "%s is %d bytes, want a copy of the binary (%d bytes)", path, len(got), len(want))
		st, err := os.Stat(path)
		require.NoError(t, err)
		assert.NotZero(t, st.Mode().Perm()&0o111, "%s is not executable", path)
		_, err = os.Stat(path + ".tmp")
		assert.True(t, os.IsNotExist(err), "temp file left behind")
	}
}

func TestRestartPrefersCurrent(t *testing.T) {
	dir := t.TempDir()
	marker, current := filepath.Join(dir, "marker"), filepath.Join(dir, "current")
	require.NoError(t, os.WriteFile(current, fmt.Appendf(nil, "#!/bin/sh\necho current > %s\n", marker), 0o755))
	t.Setenv("ZD_HELPER", "exit1")
	assert.Equal(t, 0, supervise(selfArgv(t), "", current))
	got, err := os.ReadFile(marker)
	require.NoError(t, err, "the installed binary was not started")
	assert.Equal(t, "current\n", string(got))
}

func TestRestartFallsBackToImage(t *testing.T) {
	dir := t.TempDir()
	marker, current := filepath.Join(dir, "marker"), filepath.Join(dir, "current")
	require.NoError(t, os.WriteFile(current, []byte("#!/bin/sh\nexit 0\n"), 0o644)) // not executable
	t.Setenv("ZD_HELPER", "fail-once")
	t.Setenv("ZD_MARKER", marker)
	assert.Equal(t, 0, supervise(selfArgv(t), "", current))
	got, err := os.ReadFile(marker)
	require.NoError(t, err)
	assert.Equal(t, "image", string(got), "the image's binary was restarted")
}

func TestDockerfileKeepsNethernetEntrypointOverride(t *testing.T) {
	b, err := os.ReadFile("../../Dockerfile")
	require.NoError(t, err)
	df := strings.ReplaceAll(string(b), "\r", "")
	// The NetherNet DaemonSet runs this image with command: ["/nethernet-router"], which
	// replaces the entrypoint, so the binary must still be in the image.
	assert.Contains(t, df, "COPY --from=builder /build/nethernet-router /nethernet-router")
	assert.Contains(t, df, "COPY --from=builder /build/mc-router /mc-router")
	assert.Contains(t, df, "COPY --from=builder /build/mc-router-supervisor /mc-router-supervisor")
	assert.Contains(t, df, "./cmd/mc-router-supervisor")
	assert.Contains(t, df, `ENTRYPOINT ["/mc-router-supervisor", "--", "/mc-router"]`)
}
