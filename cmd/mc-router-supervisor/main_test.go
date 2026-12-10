//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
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
		// replaced, not appended: a spawned helper that spawns again has a ZD_PARENT, and
		// Getenv returns the first of a duplicated key
		var env []string
		for _, e := range envWith("ZD_HELPER", next) {
			if !strings.HasPrefix(e, "ZD_PARENT=") {
				env = append(env, e)
			}
		}
		env = append(env, fmt.Sprintf("ZD_PARENT=%d", os.Getpid()))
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
	// reaped waits until the supervisor has reaped the parent, not only seen it exit
	reaped := func() {
		parent, _ := strconv.Atoi(os.Getenv("ZD_PARENT"))
		for i := 0; i < 2000 && !errors.Is(syscall.Kill(parent, 0), syscall.ESRCH); i++ {
			time.Sleep(5 * time.Millisecond)
		}
	}
	pidfile, marker := os.Getenv("ZD_PIDFILE"), os.Getenv("ZD_MARKER")
	if next := os.Getenv("ZD_CURRENT_NEXT"); next != "" {
		_ = os.Rename(next, strings.TrimSuffix(next, ".next")) // installs /zd/current once, as a handover does
	}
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
	case "usr2-die": // a router that dies on SIGUSR2 before it writes any result (an OOM kill)
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGUSR2)
		_ = os.WriteFile(pidfile, fmt.Append(nil, os.Getpid()), 0o644)
		select {
		case <-ch:
			os.Exit(137)
		case <-time.After(10 * time.Second):
			os.Exit(1)
		}
	case "usr2", "usr2-abort": // a router that hands over on SIGUSR2 and writes the result
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGUSR2)
		_ = os.WriteFile(pidfile, fmt.Append(nil, os.Getpid()), 0o644)
		select {
		case <-ch:
			time.Sleep(200 * time.Millisecond) // the handover takes a while
			result := fmt.Sprintf("ok at=%d pid=4242 version=v9 from=v8\n", time.Now().UnixNano())
			if mode == "usr2-abort" {
				result = fmt.Sprintf("abort at=%d reason=the next process was not ready: EOF\n", time.Now().UnixNano())
			}
			_ = os.WriteFile(os.Getenv("ZD_RESULT"), []byte(result), 0o644)
			os.Exit(0)
		case <-time.After(10 * time.Second):
			os.Exit(1)
		}
	case "handing-over": // an old router mid-handover: its successor is not ours yet
		spawn("term7-quiet")
		time.Sleep(10 * time.Second) // SIGTERM ends it before this
		os.Exit(1)
	case "term7-quiet": // the router taking over: exits 7 on SIGTERM, not in the pidfile yet
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGTERM)
		_ = os.WriteFile(marker, []byte("ready"), 0o644)
		select {
		case <-ch:
			os.Exit(7)
		case <-time.After(10 * time.Second):
			os.Exit(1)
		}
	case "hup": // a router that reloads on SIGHUP; here it records it and exits
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGHUP)
		_ = os.WriteFile(pidfile, fmt.Append(nil, os.Getpid()), 0o644)
		select {
		case <-ch:
			_ = os.WriteFile(marker, []byte("hup"), 0o644)
			os.Exit(0)
		case <-time.After(10 * time.Second):
			os.Exit(1)
		}
	case "old-dies": // the image's router: dies non-zero while a router it started takes over
		if _, err := os.Stat(marker); err == nil {
			os.Exit(0) // run again after a fallback to the image: end the test
		}
		_ = os.WriteFile(marker, []byte("ran"), 0o644)
		_ = os.WriteFile(pidfile, fmt.Append(nil, os.Getpid()), 0o644)
		if next := os.Getenv("ZD_NEXT_HELPER"); next != "" {
			spawn(next)
		} else {
			spawn("takeover-1")
		}
		os.Exit(1)
	case "takeover-1": // takes over while current's first run is up, later hands over to takeover-2
		orphaned()
		for { // files, not sleeps, order the steps: a race-built helper starts slowly under load
			if _, err := os.Stat(os.Getenv("ZD_COUNTER")); err == nil {
				break // the supervisor restarted from current after the old router died
			}
			time.Sleep(10 * time.Millisecond)
		}
		_ = os.WriteFile(pidfile, fmt.Append(nil, os.Getpid()), 0o644)
		_ = os.WriteFile(marker+".t1", nil, 0o644) // current's first run crashes now
		time.Sleep(500 * time.Millisecond)
		spawn("takeover-2")
		for {
			if pid, err := readPid(pidfile); err == nil && pid != os.Getpid() {
				os.Exit(0)
			}
			time.Sleep(10 * time.Millisecond)
		}
	case "takeover-2": // takes the pidfile, then crashes once its parent has exited
		_ = os.WriteFile(pidfile, fmt.Append(nil, os.Getpid()), 0o644)
		reaped() // the supervisor must see takeover-1 go while this one lives
		time.Sleep(300 * time.Millisecond)
		os.Exit(1)
	case "takeover-crash": // takes over while current's first run is up, crashes once that run is reaped
		orphaned()
		for {
			if _, err := os.Stat(os.Getenv("ZD_COUNTER")); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		_ = os.WriteFile(pidfile, fmt.Append(nil, os.Getpid()), 0o644)
		_ = os.WriteFile(marker+".t1", nil, 0o644)
		run1, _ := readPid(marker + ".run1")
		for i := 0; i < 2000 && !errors.Is(syscall.Kill(run1, 0), syscall.ESRCH); i++ {
			time.Sleep(5 * time.Millisecond)
		}
		os.Exit(1)
	case "late-takeover": // takes the pidfile only after its parent was reaped, then crashes
		reaped()
		_ = os.WriteFile(pidfile, fmt.Append(nil, os.Getpid()), 0o644)
		os.Exit(1)
	case "image-n": // the image's router: crashes, then (after a fallback) hands over, then exits clean
		n := 1
		if b, err := os.ReadFile(marker + ".image"); err == nil {
			n += len(b)
		}
		_ = os.WriteFile(marker+".image", []byte(strings.Repeat("x", n)), 0o644)
		switch n {
		case 1:
			os.Exit(1)
		case 2:
			spawn("takeover-then-crash")
			for {
				if pid, err := readPid(pidfile); err == nil && pid != os.Getpid() {
					os.Exit(0)
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
		os.Exit(0)
	case "takeover-then-crash":
		_ = os.WriteFile(pidfile, fmt.Append(nil, os.Getpid()), 0o644)
		reaped()
		os.Exit(1)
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

// startUsr2 runs a helper router that hands over on SIGUSR2 and writes result.
func startUsr2(t *testing.T, mode, pidfile, result string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(selfArgv(t)[0])
	cmd.Env = append(envWith("ZD_HELPER", mode), "ZD_PIDFILE="+pidfile, "ZD_RESULT="+result)
	require.NoError(t, cmd.Start())
	waitPidfile(t, pidfile)
	return cmd
}

func TestInstallCopiesSelfAndSignalsPidfile(t *testing.T) {
	dir := t.TempDir()
	pidfile, to, current := filepath.Join(dir, "router.pid"), filepath.Join(dir, "next"), filepath.Join(dir, "current")
	result := filepath.Join(dir, "handover.result")
	require.NoError(t, os.WriteFile(to, []byte("old binary"), 0o755)) // replaced by rename, as a running binary must be
	self := selfArgv(t)[0]
	cmd := startUsr2(t, "usr2", pidfile, result)

	old, r, err := install(self, to, current, pidfile, result, 5*time.Second)
	require.NoError(t, err)
	assert.Equal(t, cmd.Process.Pid, old)
	assert.Equal(t, 4242, r.pid, "the new pid comes from the handover's result")
	assert.Equal(t, "v9", r.version)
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
	// installed by the image's first run: a current present at start would run first
	require.NoError(t, os.WriteFile(current+".next", fmt.Appendf(nil, "#!/bin/sh\necho current > %s\n", marker), 0o755))
	t.Setenv("ZD_CURRENT_NEXT", current+".next")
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

// F2 review M5: SIGTERM during a handover reaches the old router; the one taking over
// becomes the supervisor's child when the old one exits, and gets it then.
func TestSuperviseForwardsTermToTheRouterTakingOver(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker")
	t.Setenv("ZD_HELPER", "handing-over")
	t.Setenv("ZD_MARKER", marker)
	done := make(chan int, 1)
	go func() { done <- supervise(selfArgv(t), filepath.Join(dir, "router.pid"), "") }()
	require.Eventually(t, func() bool { _, err := os.Stat(marker); return err == nil }, 5*time.Second, 10*time.Millisecond)
	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGTERM))
	select {
	case code := <-done:
		assert.Equal(t, 7, code, "the router taking over exits 7 on SIGTERM")
	case <-time.After(5 * time.Second):
		t.Fatal("SIGTERM never reached the router taking over")
	}
}

// F2 review M6 (#1562): an installed binary that exits within 10 s of start three
// times in a row is dropped for the image's binary.
func TestCrashingCurrentFallsBackToTheImage(t *testing.T) {
	dir := t.TempDir()
	marker, current := filepath.Join(dir, "marker"), filepath.Join(dir, "current")
	// installed by the image's first run: a current present at start would run first
	require.NoError(t, os.WriteFile(current+".next", []byte("#!/bin/sh\nexit 1\n"), 0o755))
	t.Setenv("ZD_CURRENT_NEXT", current+".next")
	t.Setenv("ZD_HELPER", "fail-once")
	t.Setenv("ZD_MARKER", marker)
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	done := make(chan int, 1)
	go func() { done <- supervise(selfArgv(t), "", current) }()
	select {
	case code := <-done:
		assert.Equal(t, 0, code)
	case <-time.After(15 * time.Second):
		t.Fatal("the crashing installed binary was restarted for good")
	}
	got, err := os.ReadFile(marker)
	require.NoError(t, err)
	assert.Equal(t, "image", string(got), "the image's binary did not run after the fallback")
	assert.Equal(t, 3, strings.Count(logs.String(), "SUPERVISOR_RESTART binary="+current), logs.String())
	assert.Contains(t, logs.String(), "SUPERVISOR_FALLBACK")
}

// F2 review M7 and the controller's ruling: the supervisor ignores SIGHUP with one log
// line. Forwarded, it would reach the router's reload, a crash with no routes file.
func TestSuperviseIgnoresHup(t *testing.T) {
	dir := t.TempDir()
	pidfile, marker := filepath.Join(dir, "router.pid"), filepath.Join(dir, "marker")
	t.Setenv("ZD_HELPER", "hup")
	t.Setenv("ZD_PIDFILE", pidfile)
	t.Setenv("ZD_MARKER", marker)
	var logs syncBuffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	done := make(chan int, 1)
	go func() { done <- supervise(selfArgv(t), pidfile, "") }()
	waitPidfile(t, pidfile)
	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGHUP))
	time.Sleep(500 * time.Millisecond)
	_, err := os.Stat(marker)
	assert.True(t, os.IsNotExist(err), "SIGHUP reached the router")
	select {
	case code := <-done:
		t.Fatalf("the supervisor returned %d after SIGHUP", code)
	default:
	}
	assert.Equal(t, 1, strings.Count(logs.String(), "SUPERVISOR ignored SIGHUP"), logs.String())

	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGTERM)) // end the helper
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the supervisor did not stop on SIGTERM")
	}
}

// syncBuffer is a bytes.Buffer the supervisor's log goroutines and the test share.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// F2 review I2 (#1561): install waits for the handover's own result, newer than its
// start, and an abort fails it with the reason and leaves /zd/current alone.
func TestInstallReportsAnAbortAndIgnoresAnOlderResult(t *testing.T) {
	dir := t.TempDir()
	pidfile, to, current := filepath.Join(dir, "router.pid"), filepath.Join(dir, "next"), filepath.Join(dir, "current")
	result := filepath.Join(dir, "handover.result")
	stale := fmt.Sprintf("ok at=%d pid=1 version=stale from=x\n", time.Now().Add(-time.Minute).UnixNano())
	require.NoError(t, os.WriteFile(result, []byte(stale), 0o644))
	cmd := startUsr2(t, "usr2-abort", pidfile, result)

	_, _, err := install(selfArgv(t)[0], to, current, pidfile, result, 5*time.Second)
	require.ErrorContains(t, err, "the handover aborted: the next process was not ready: EOF")
	require.NoError(t, cmd.Wait())
	_, err = os.Stat(current)
	assert.True(t, os.IsNotExist(err), "an aborted handover's binary became current")
}

func TestInstallGivesUpAtItsCap(t *testing.T) {
	dir := t.TempDir()
	pidfile := filepath.Join(dir, "router.pid")
	require.NoError(t, os.WriteFile(pidfile, fmt.Append(nil, os.Getpid()), 0o644)) // ignores SIGUSR2: never answers
	signal.Ignore(syscall.SIGUSR2)
	t.Cleanup(func() { signal.Reset(syscall.SIGUSR2) })
	_, _, err := install(selfArgv(t)[0], filepath.Join(dir, "next"), filepath.Join(dir, "current"), pidfile,
		filepath.Join(dir, "handover.result"), 300*time.Millisecond)
	require.ErrorContains(t, err, "no handover result")
}

// Controller ruling: when the old router dies without writing a result, install stops
// at once; the 10-minute cap is only for a router that is alive but hung.
func TestInstallStopsWhenTheOldRouterDiesWithoutAResult(t *testing.T) {
	dir := t.TempDir()
	pidfile, current := filepath.Join(dir, "router.pid"), filepath.Join(dir, "current")
	cmd := startUsr2(t, "usr2-die", pidfile, filepath.Join(dir, "handover.result"))
	go func() { _ = cmd.Wait() }() // reaped, as the supervisor does in the pod
	t0 := time.Now()
	_, _, err := install(selfArgv(t)[0], filepath.Join(dir, "next"), current, pidfile, filepath.Join(dir, "handover.result"), time.Minute)
	require.ErrorContains(t, err, "reason=old-exited")
	assert.Less(t, time.Since(t0), 5*time.Second, "install waited on a dead router")
	_, err = os.Stat(current)
	assert.True(t, os.IsNotExist(err))
}

// Controller ruling on M6: a router that arrived by handover resets the quick-crash
// count, so crashes of /zd/current before it do not add to crashes after it.
func TestQuickCrashCountResetsWhenARouterTakesOverByHandover(t *testing.T) {
	// run 1 crashes once takeover-1 holds the pidfile, runs 2-3 crash at once, run 4 exits clean
	logs, runs := superviseWith(t, "old-dies", `[ "$n" = 1 ] && for i in $(seq 200); do [ -e %[2]s.t1 ] && break; sleep 0.05; done
[ "$n" -ge 4 ] && exit 0
exit 1
`)
	assert.NotContains(t, logs, "SUPERVISOR_FALLBACK", "a crash from before the handover counted")
	assert.Equal(t, "4", runs, "log:\n%s", logs)
	assert.Contains(t, logs, "SUPERVISOR adopted pid=")
}

// F2 re-review N3: a quick exit of current while a router that came by handover holds
// the pidfile (as on EADDRINUSE) is counted before the adoption resets the count.
func TestQuickExitBeforeTheAdoptionDoesNotCount(t *testing.T) {
	t.Setenv("ZD_NEXT_HELPER", "takeover-crash")
	logs, runs := superviseWith(t, "old-dies", `[ "$n" = 1 ] && echo $$ > %[2]s.run1 && for i in $(seq 200); do [ -e %[2]s.t1 ] && break; sleep 0.05; done
[ "$n" -ge 4 ] && exit 0
exit 1
`)
	assert.NotContains(t, logs, "SUPERVISOR_FALLBACK", "the exit beside the handover counted")
	assert.Equal(t, "4", runs, "log:\n%s", logs)
}

// F2 re-review N3: the old router is reaped before the new one writes the pidfile, and
// the next reap is the new router's own death. That reap still adopts it.
func TestAdoptionSurvivesTheOldRouterBeingReapedFirst(t *testing.T) {
	t.Setenv("ZD_NEXT_HELPER", "late-takeover")
	logs, _, dir := runSupervised(t, "old-dies", "sleep 0.5\nexit 0\n", true)
	late, err := readPid(filepath.Join(dir, "router.pid")) // only the late takeover writes it after the old router
	require.NoError(t, err)
	assert.Contains(t, logs, fmt.Sprintf("SUPERVISOR adopted pid=%d by handover", late))
}

// F2 re-review N4: a handover after SUPERVISOR_FALLBACK clears it, so the next restart
// runs /zd/current again.
func TestHandoverAfterAFallbackClearsIt(t *testing.T) {
	logs, runs := superviseWith(t, "image-n", "[ \"$n\" -ge 4 ] && exit 0\nexit 1\n")
	require.Contains(t, logs, "SUPERVISOR_FALLBACK")
	require.Contains(t, logs, "SUPERVISOR adopted pid=")
	restarts := regexp.MustCompile(`SUPERVISOR_RESTART binary=(\S+)`).FindAllStringSubmatch(logs, -1)
	require.NotEmpty(t, restarts)
	assert.True(t, strings.HasSuffix(restarts[len(restarts)-1][1], "/current"), "log:\n%s", logs)
	assert.Equal(t, "4", runs, "log:\n%s", logs)
}

// Controller ruling 5 (spec A6): the first start in a container runs /zd/current when it
// is there, since the emptyDir outlives a container restart; the M6 fallback still
// guards it.
func TestFirstStartPrefersCurrent(t *testing.T) {
	dir := t.TempDir()
	marker, current := filepath.Join(dir, "marker"), filepath.Join(dir, "current")
	require.NoError(t, os.WriteFile(current, []byte("#!/bin/sh\nexit 1\n"), 0o755))
	t.Setenv("ZD_HELPER", "fail-once")
	t.Setenv("ZD_MARKER", marker)
	var logs syncBuffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	done := make(chan int, 1)
	go func() { done <- supervise(selfArgv(t), "", current) }()
	select {
	case code := <-done:
		assert.Equal(t, 0, code)
	case <-time.After(20 * time.Second):
		t.Fatalf("the supervisor never finished; log:\n%s", logs.String())
	}
	first, _, _ := strings.Cut(logs.String(), "\n")
	assert.Regexp(t, `SUPERVISOR started pid=\d+ `+regexp.QuoteMeta(current)+`( |$)`, first, "the first start did not run current")
	assert.Contains(t, logs.String(), "SUPERVISOR_FALLBACK")
	// the first start counts: runs 1-3 of current are the start and 2 restarts (F2 re-review P3)
	assert.Equal(t, 2, strings.Count(logs.String(), "SUPERVISOR_RESTART binary="+current+" "), logs.String())
	got, err := os.ReadFile(marker)
	require.NoError(t, err)
	assert.Equal(t, "image", string(got), "the image's binary did not run after the fallback")
}

// F2 re-review P1: a router the supervisor started is never taken for one that came by
// handover, even once it is dead. Runs 1-2 of current write the pidfile and crash, run 3
// crashes before it writes; the third quick crash falls back for good.
func TestCrashLoopThatWritesThePidfileFallsBack(t *testing.T) {
	logs, runs, dir := runSupervised(t, "fail-once", `[ "$n" -le 2 ] && echo $$ > %[3]s
[ "$n" -ge 4 ] && exit 0
exit 1
`, false)
	assert.Contains(t, logs, "SUPERVISOR_FALLBACK")
	assert.NotContains(t, logs, "by handover")
	assert.Equal(t, "3", runs, "log:\n%s", logs)
	got, err := os.ReadFile(filepath.Join(dir, "marker"))
	require.NoError(t, err)
	assert.Equal(t, "image", string(got), "the image's binary did not run after the fallback")
}

// F2 re-review P1: odd runs of current write the pidfile, even runs do not; the loop
// falls back after 3 quick crashes and adopts nothing.
func TestAlternatingCrashLoopFallsBack(t *testing.T) {
	logs, runs, _ := runSupervised(t, "fail-once", `[ $((n %% 2)) = 1 ] && echo $$ > %[3]s
[ "$n" -ge 10 ] && exit 0
exit 1
`, false)
	assert.Contains(t, logs, "SUPERVISOR_FALLBACK")
	assert.NotContains(t, logs, "by handover")
	assert.Equal(t, "3", runs, "log:\n%s", logs)
}

// Controller ruling on the re-review's out-of-range note: a pidfile left by the previous
// container must not stand for a live router. Here it names a live process (the test
// itself), which made the first start's crash look like a router's exit while another
// router lived, so nothing was restarted.
func TestSuperviseIgnoresAPidfileFromBeforeItsStart(t *testing.T) {
	dir := t.TempDir()
	pidfile, marker := filepath.Join(dir, "router.pid"), filepath.Join(dir, "marker")
	require.NoError(t, os.WriteFile(pidfile, fmt.Append(nil, os.Getpid()), 0o644))
	t.Setenv("ZD_HELPER", "fail-once")
	t.Setenv("ZD_MARKER", marker)
	done := make(chan int, 1)
	go func() { done <- supervise(selfArgv(t), pidfile, "") }()
	select {
	case code := <-done:
		assert.Equal(t, 0, code)
	case <-time.After(10 * time.Second):
		t.Fatal("the supervisor never finished")
	}
	got, err := os.ReadFile(marker)
	require.NoError(t, err)
	assert.Equal(t, "image", string(got), "the first start's crash was not restarted")
}

// superviseWith runs supervise with helper mode as the image's binary and script as
// /zd/current. The script is staged as current.next, which the image's first run
// installs: a current present at start would run first (ruling 5).
func superviseWith(t *testing.T, mode, script string) (logs, runs string) {
	logs, runs, _ = runSupervised(t, mode, script, true)
	return logs, runs
}

// runSupervised runs supervise with helper mode as the image's binary and script as
// /zd/current, staged for the image's first run to install, or present from the start.
// In script, $n is the run's number, %[2]s the marker path and %[3]s the pidfile. It
// returns the log, the number of runs of current and the test's directory.
func runSupervised(t *testing.T, mode, script string, staged bool) (logs, runs, dir string) {
	dir = t.TempDir()
	pidfile, marker, current := filepath.Join(dir, "router.pid"), filepath.Join(dir, "marker"), filepath.Join(dir, "current")
	counter := filepath.Join(dir, "runs")
	body := fmt.Appendf(nil, "#!/bin/sh\nn=$(cat %[1]s 2>/dev/null || echo 0)\nn=$((n+1))\necho $n > %[1]s\n"+script, counter, marker, pidfile)
	if staged {
		require.NoError(t, os.WriteFile(current+".next", body, 0o755))
		t.Setenv("ZD_CURRENT_NEXT", current+".next")
	} else {
		require.NoError(t, os.WriteFile(current, body, 0o755))
	}
	t.Setenv("ZD_HELPER", mode)
	t.Setenv("ZD_COUNTER", counter)
	t.Setenv("ZD_PIDFILE", pidfile)
	t.Setenv("ZD_MARKER", marker)
	var buf syncBuffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	done := make(chan int, 1)
	go func() { done <- supervise(selfArgv(t), pidfile, current) }()
	select {
	case code := <-done:
		assert.Equal(t, 0, code)
	case <-time.After(30 * time.Second):
		t.Fatalf("the supervisor never finished; log:\n%s", buf.String())
	}
	b, _ := os.ReadFile(counter)
	return buf.String(), strings.TrimSpace(string(b)), dir
}

// Right after a container start the first router has not written the pidfile yet:
// install waits for it.
func TestInstallWaitsForThePidfile(t *testing.T) {
	dir := t.TempDir()
	pidfile, result := filepath.Join(dir, "router.pid"), filepath.Join(dir, "handover.result")
	early := filepath.Join(dir, "early.pid")
	cmd := startUsr2(t, "usr2", early, result)
	go func() {
		time.Sleep(time.Second)
		_ = os.Rename(early, pidfile)
	}()
	old, _, err := install(selfArgv(t)[0], filepath.Join(dir, "next"), filepath.Join(dir, "current"), pidfile, result, 5*time.Second)
	require.NoError(t, err)
	assert.Equal(t, cmd.Process.Pid, old)
	require.NoError(t, cmd.Wait())
}

func TestInstallFailsWhenThePidfileNeverAppears(t *testing.T) {
	defer func(w time.Duration) { pidfileWait = w }(pidfileWait)
	pidfileWait = 300 * time.Millisecond
	dir := t.TempDir()
	t0 := time.Now()
	_, _, err := install(selfArgv(t)[0], filepath.Join(dir, "next"), filepath.Join(dir, "current"),
		filepath.Join(dir, "router.pid"), filepath.Join(dir, "handover.result"), 5*time.Second)
	require.ErrorContains(t, err, "reason=no-pidfile")
	assert.GreaterOrEqual(t, time.Since(t0), 300*time.Millisecond, "failed before the wait")
}

// Review M1: in the supervisor's restart window the pidfile still names the dead
// router. Its ESRCH means "not yet": install waits for the next router's pid.
func TestInstallWaitsPastADeadRouterInThePidfile(t *testing.T) {
	dir := t.TempDir()
	pidfile, result := filepath.Join(dir, "router.pid"), filepath.Join(dir, "handover.result")
	dead := exec.Command(selfArgv(t)[0])
	dead.Env = envWith("ZD_HELPER", "exit1")
	_ = dead.Run() // exited and reaped
	require.NoError(t, os.WriteFile(pidfile, fmt.Append(nil, dead.Process.Pid), 0o644))

	early := filepath.Join(dir, "early.pid")
	cmd := startUsr2(t, "usr2", early, result)
	go func() {
		time.Sleep(time.Second)
		_ = os.Rename(early, pidfile)
	}()
	old, _, err := install(selfArgv(t)[0], filepath.Join(dir, "next"), filepath.Join(dir, "current"), pidfile, result, 5*time.Second)
	require.NoError(t, err)
	assert.Equal(t, cmd.Process.Pid, old)
	require.NoError(t, cmd.Wait())
}

func TestInstallFailsWhenThePidfileKeepsNamingADeadRouter(t *testing.T) {
	defer func(w time.Duration) { pidfileWait = w }(pidfileWait)
	pidfileWait = 300 * time.Millisecond
	dir := t.TempDir()
	pidfile := filepath.Join(dir, "router.pid")
	dead := exec.Command(selfArgv(t)[0])
	dead.Env = envWith("ZD_HELPER", "exit1")
	_ = dead.Run()
	require.NoError(t, os.WriteFile(pidfile, fmt.Append(nil, dead.Process.Pid), 0o644))
	t0 := time.Now()
	_, _, err := install(selfArgv(t)[0], filepath.Join(dir, "next"), filepath.Join(dir, "current"), pidfile,
		filepath.Join(dir, "handover.result"), 5*time.Second)
	require.ErrorContains(t, err, "reason=no-pidfile")
	assert.GreaterOrEqual(t, time.Since(t0), 300*time.Millisecond, "failed before the wait")
}

// R1 review I5: a pidfile naming PID 1 is a router with no supervisor; signalling it
// would end the container. install refuses at once.
func TestInstallRefusesPid1(t *testing.T) {
	dir := t.TempDir()
	pidfile := filepath.Join(dir, "router.pid")
	require.NoError(t, os.WriteFile(pidfile, []byte("1\n"), 0o644))
	t0 := time.Now()
	old, _, err := install(selfArgv(t)[0], filepath.Join(dir, "next"), filepath.Join(dir, "current"), pidfile,
		filepath.Join(dir, "handover.result"), 5*time.Second)
	require.ErrorContains(t, err, "reason=pid1")
	assert.Equal(t, 0, old)
	assert.Less(t, time.Since(t0), 2*time.Second, "refused at once, no wait")
}
