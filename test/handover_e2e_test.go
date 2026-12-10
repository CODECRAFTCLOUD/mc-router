//go:build linux

// Package test holds the end-to-end handover tests. They build mc-router twice, run it
// in routes-file mode in front of an in-test echo backend, and hand the running router
// over between the builds with SIGUSR2. Linux only (SCM_RIGHTS); from Windows run:
//
//	podman run --rm -v "$(pwd -W):/src" -w /src docker.io/library/golang:1.27.2 go test ./test -run Handover -v
package test

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/itzg/mc-router/handover"
	"github.com/itzg/mc-router/server"
	"github.com/pires/go-proxyproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const host = "mc.example.com"

var bins struct {
	once sync.Once
	dir  string
	err  error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if bins.dir != "" {
		_ = os.RemoveAll(bins.dir)
	}
	os.Exit(code)
}

// build returns a binary built once per run: "v1" or "v2" (mc-router with that
// version), "fakechild" or "supervisor".
func build(t *testing.T, name string) string {
	t.Helper()
	bins.once.Do(func() {
		if bins.dir, bins.err = os.MkdirTemp("", "zd-e2e"); bins.err != nil {
			return
		}
		for _, b := range [][3]string{
			{"v1", "./cmd/mc-router", "-X main.version=v1"},
			{"v2", "./cmd/mc-router", "-X main.version=v2"},
			{"fakechild", "./test/testdata/fakechild", ""},
			{"supervisor", "./cmd/mc-router-supervisor", ""},
		} {
			cmd := exec.Command("go", "build", "-buildvcs=false", "-ldflags", b[2], "-o", filepath.Join(bins.dir, b[0]), b[1])
			cmd.Dir = ".."
			if out, err := cmd.CombinedOutput(); err != nil {
				bins.err = fmt.Errorf("build %s: %v\n%s", b[0], err, out)
				return
			}
		}
	})
	require.NoError(t, bins.err)
	return filepath.Join(bins.dir, name)
}

// startBackend is a Minecraft server stand-in: it strips the router's PROXY header,
// reads the handshake and the Login Start, then echoes every byte.
func startBackend(t *testing.T) string {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ln := &proxyproto.Listener{Listener: raw}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				r := bufio.NewReader(conn)
				for range 2 {
					n, err := binary.ReadUvarint(r)
					if err != nil {
						return
					}
					if _, err := r.Discard(int(n)); err != nil {
						return
					}
				}
				_, _ = io.Copy(conn, r)
			}()
		}
	}()
	return raw.Addr().String()
}

func frame(b []byte) []byte { return append(binary.AppendUvarint(nil, uint64(len(b))), b...) }

func mcString(b []byte, s string) []byte {
	return append(binary.AppendUvarint(b, uint64(len(s))), s...)
}

// joinParts returns a login handshake for host and a Login Start as name.
func joinParts(name string) (handshake, loginStart []byte) {
	hs := binary.AppendUvarint([]byte{0x00}, 758)
	hs = mcString(hs, host)
	hs = append(hs, 0x63, 0xdd)
	hs = binary.AppendUvarint(hs, 2)
	return frame(hs), frame(mcString([]byte{0x00}, name))
}

type router struct {
	t                                 *testing.T
	dir, next, pidfile, result, logAt string
	game, api                         string
	seen                              sync.Map      // every router pid, for cleanup
	top                               chan struct{} // closed when the process the test started exits
}

// pickAddr picks the router's game and API addresses; a test replaces it to force a
// collision.
var pickAddr = freeAddr

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	return ln.Addr().String()
}

// startRouter runs bin in the prod shape: PROXY in and out, no rate limits (every
// test client comes from one address).
func startRouter(t *testing.T, bin string, extra ...string) *router {
	t.Helper()
	return startRouterUnder(t, "", bin, extra...)
}

// startSupervised runs bin under the supervisor, as the image's entrypoint does.
func startSupervised(t *testing.T, bin string, extra ...string) *router {
	t.Helper()
	return startRouterUnder(t, build(t, "supervisor"), bin, extra...)
}

// startRouterUnder runs bin, or supervisor with bin under it. A port freeAddr picked
// can be taken before the router binds it, so a start that reports the address in use
// is tried again on fresh ports.
func startRouterUnder(t *testing.T, supervisor, bin string, extra ...string) *router {
	t.Helper()
	for try := 1; ; try++ {
		if r := tryStartRouter(t, supervisor, bin, extra...); r != nil {
			return r
		}
		require.Less(t, try, 5, "the router found its ports taken %d times", try)
	}
}

// tryStartRouter returns the started router, or nil after a bind failure.
func tryStartRouter(t *testing.T, supervisor, bin string, extra ...string) *router {
	t.Helper()
	dir := t.TempDir()
	r := &router{t: t, dir: dir, next: filepath.Join(dir, "next"), pidfile: filepath.Join(dir, "router.pid"),
		result: filepath.Join(dir, "handover.result"), logAt: filepath.Join(dir, "router.log"), game: pickAddr(t), api: pickAddr(t)}
	routes := filepath.Join(dir, "routes.json")
	require.NoError(t, os.WriteFile(routes, fmt.Appendf(nil, `{"mappings":{%q:%q}}`, host, startBackend(t)), 0o644))
	logf, err := os.Create(r.logAt)
	require.NoError(t, err)
	defer logf.Close()
	_, port, _ := net.SplitHostPort(r.game)
	args := append([]string{"--port=" + port, "--api-binding=" + r.api, "--routes-config=" + routes,
		"--handover-next=" + r.next, "--handover-pidfile=" + r.pidfile, "--handover-result=" + r.result,
		"--connection-rate-limit=0", "--conn-rate-limit-per-ip=0",
		"--receive-proxy-protocol", "--trusted-proxies=127.0.0.0/8", "--use-proxy-protocol"}, extra...)
	if supervisor != "" {
		args = append([]string{"--pidfile=" + r.pidfile, "--current=" + filepath.Join(dir, "current"), "--", bin}, args...)
		bin = supervisor
	}
	cmd := exec.Command(bin, args...)
	cmd.Stdout, cmd.Stderr = logf, logf
	require.NoError(t, cmd.Start())
	r.seen.Store(cmd.Process.Pid, true)
	r.top = make(chan struct{})
	go func() { _ = cmd.Wait(); close(r.top) }() // later routers are orphans of the one before
	t.Cleanup(r.killAll)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("router log:\n%s", r.log())
		}
	})
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if pid := r.pid(); (pid == cmd.Process.Pid || supervisor != "" && pid != 0) && r.apiUp() == nil {
			return r
		}
		if strings.Contains(r.log(), "address already in use") {
			t.Logf("router ports taken, starting again; log:\n%s", r.log())
			r.killAll()
			return nil
		}
		require.False(t, time.Now().After(deadline), "router did not start; log:\n%s", r.log())
	}
}

func (r *router) killAll() {
	r.seen.Range(func(pid, _ any) bool {
		_ = syscall.Kill(pid.(int), syscall.SIGKILL)
		return true
	})
}

// handoverResult is the last handover's outcome line; "" when there is none.
func (r *router) handoverResult() string {
	b, _ := os.ReadFile(r.result)
	return string(b)
}

func (r *router) log() string {
	b, _ := os.ReadFile(r.logAt)
	return string(b)
}

// pid reads the pidfile; 0 when it is missing or being replaced.
func (r *router) pid() int {
	b, err := os.ReadFile(r.pidfile)
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return 0
	}
	r.seen.Store(pid, true)
	return pid
}

var apiClient = &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}

func (r *router) apiUp() error {
	resp, err := apiClient.Get("http://" + r.api + "/routes")
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// install puts bin at the router's --handover-next path, as the install step does.
func (r *router) install(bin string) {
	b, err := os.ReadFile(bin)
	require.NoError(r.t, err)
	require.NoError(r.t, os.WriteFile(r.next+".tmp", b, 0o755))
	require.NoError(r.t, os.Rename(r.next+".tmp", r.next))
}

func (r *router) signal() int {
	old := r.pid()
	require.NotZero(r.t, old)
	require.NoError(r.t, syscall.Kill(old, syscall.SIGUSR2))
	return old
}

// waitTakeover waits for a new pid in the pidfile and for old to exit.
func (r *router) waitTakeover(old int) int {
	var pid int
	require.Eventually(r.t, func() bool { pid = r.pid(); return pid != 0 && pid != old },
		90*time.Second, 20*time.Millisecond, "no new pid; log:\n%s", r.log())
	require.Eventually(r.t, func() bool { return gone(old) }, 90*time.Second, 20*time.Millisecond,
		"the old process did not exit; log:\n%s", r.log())
	return pid
}

func (r *router) handover(bin string) int {
	r.install(bin)
	return r.waitTakeover(r.signal())
}

func (r *router) waitLog(substr string) {
	require.Eventually(r.t, func() bool { return strings.Contains(r.log(), substr) }, 20*time.Second, 20*time.Millisecond,
		"no %q in the log:\n%s", substr, r.log())
}

// gone: no such process, or a zombie (an orphan nobody here reaps).
func gone(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return true
	}
	i := bytes.LastIndexByte(b, ')')
	return i < 0 || i+2 >= len(b) || b[i+2] == 'Z'
}

func (r *router) dial() net.Conn {
	conn, err := net.DialTimeout("tcp", r.game, 5*time.Second)
	require.NoError(r.t, err)
	r.t.Cleanup(func() { _ = conn.Close() })
	_, err = fmt.Fprintf(conn, "PROXY TCP4 1.2.3.4 10.0.0.1 40000 25565\r\n")
	require.NoError(r.t, err)
	return conn
}

func (r *router) join(name string) net.Conn {
	conn := r.dial()
	hs, login := joinParts(name)
	_, err := conn.Write(append(hs, login...))
	require.NoError(r.t, err)
	echoes(r.t, conn, []byte("first bytes of "+name))
	return conn
}

func echoes(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, err := conn.Write(payload)
	require.NoError(t, err)
	got := make([]byte, len(payload))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	require.Equal(t, payload, got)
}

// stream sends seeded bytes and checks the echo until stop.
type stream struct {
	conn     net.Conn
	rnd      *rand.Rand
	rounds   int
	err      error
	mismatch bool
}

func (s *stream) run(stop <-chan struct{}) {
	out, in := make([]byte, 4096), make([]byte, 4096)
	for {
		select {
		case <-stop:
			return
		default:
		}
		s.rnd.Read(out)
		_ = s.conn.SetDeadline(time.Now().Add(30 * time.Second))
		if _, s.err = s.conn.Write(out); s.err != nil {
			return
		}
		if _, s.err = io.ReadFull(s.conn, in); s.err != nil {
			return
		}
		if !bytes.Equal(out, in) {
			s.mismatch, s.err = true, errors.New("echo differs")
			return
		}
		s.rounds++
		time.Sleep(5 * time.Millisecond)
	}
}

// probeAPI asks /routes every 20 ms until stop and returns the failures.
func (r *router) probeAPI(stop <-chan struct{}) func() []string {
	var mu sync.Mutex
	var fails []string
	var probes atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
			probes.Add(1)
			if err := r.apiUp(); err != nil {
				mu.Lock()
				fails = append(fails, err.Error())
				mu.Unlock()
			}
		}
	}()
	return func() []string {
		<-done
		r.t.Logf("API probes: %d, failed: %d", probes.Load(), len(fails))
		return fails
	}
}

var (
	reIn  = regexp.MustCompile(`HANDOVER_IN version=(\S+) from=(\S+) protocol=\d+ pairs=(\d+) pauseMs=([\d.]+)`)
	reOut = regexp.MustCompile(`HANDOVER_OUT version=\S+ to=\S+ protocol=\d+ pairs=(\d+) late=(\d+) unfinished=(\d+) ms=([\d.]+)`)
)

func TestHandoverKeepsSessions(t *testing.T) {
	mr := miniredis.RunT(t) // bot-join protection on, so SaveNow and Reload run
	r := startRouter(t, build(t, "v1"), "--bot-store-addr="+mr.Addr(), "--node-name=e2e")
	const n = 50
	streams := make([]*stream, n)
	for i := range streams {
		streams[i] = &stream{conn: r.join(fmt.Sprintf("p%d", i)), rnd: rand.New(rand.NewSource(int64(i)))}
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for _, s := range streams {
		wg.Go(func() { s.run(stop) })
	}
	apiFails := r.probeAPI(stop)
	time.Sleep(500 * time.Millisecond)

	order := []string{"v2", "v1", "v2", "v1", "v2"}
	for _, v := range order {
		r.handover(build(t, v))
		time.Sleep(500 * time.Millisecond)
	}
	close(stop)
	wg.Wait()

	dropped, mismatched := 0, 0
	for i, s := range streams {
		if s.err != nil {
			dropped++
			t.Errorf("session %d after %d rounds: %v", i, s.rounds, s.err)
		}
		if s.mismatch {
			mismatched++
		}
		assert.NotZero(t, s.rounds, "session %d never echoed", i)
	}
	assert.Empty(t, apiFails(), "the API port must answer throughout")

	log := r.log()
	ins, outs := reIn.FindAllStringSubmatch(log, -1), reOut.FindAllStringSubmatch(log, -1)
	require.Len(t, ins, len(order), "log:\n%s", log)
	require.Len(t, outs, len(order))
	for i, m := range ins {
		assert.Equal(t, order[i], m[1], "handover %d version", i)
		assert.Equal(t, strconv.Itoa(n), m[3], "handover %d pairs", i)
		t.Logf("handover %d: %s -> %s pairs=%s pauseMs=%s (out: pairs=%s late=%s unfinished=%s ms=%s)",
			i+1, m[2], m[1], m[3], m[4], outs[i][1], outs[i][2], outs[i][3], outs[i][4])
	}
	t.Logf("sessions=%d dropped=%d mismatched=%d", n, dropped, mismatched)
	assert.NotContains(t, log, "HANDOVER_ABORT")
}

func TestHandoverLateSession(t *testing.T) {
	r := startRouter(t, build(t, "v1"))
	conn := r.dial()
	hs, login := joinParts("late")
	_, err := conn.Write(hs)
	require.NoError(t, err)
	time.Sleep(200 * time.Millisecond) // the old process has it and waits for the Login Start

	r.install(build(t, "v2"))
	old := r.signal()
	time.Sleep(2 * time.Second)
	_, err = conn.Write(login)
	require.NoError(t, err)
	r.waitTakeover(old)

	echoes(t, conn, []byte("served by the new process"))
	m := reOut.FindStringSubmatch(r.log())
	require.NotNil(t, m, "log:\n%s", r.log())
	assert.Equal(t, "1", m[2], "the session went over in a late batch")
}

// abortKeepsServing checks the outcome every abort must have: same process, the
// session untouched, new joins served, the API up.
func abortKeepsServing(t *testing.T, r *router, old int, a net.Conn) {
	t.Helper()
	r.waitLog("HANDOVER_ABORT")
	assert.Equal(t, old, r.pid(), "the pidfile must still name the old process")
	assert.False(t, gone(old))
	assert.True(t, strings.HasPrefix(r.handoverResult(), "abort "), "result %q", r.handoverResult())
	echoes(t, a, []byte("alice untouched by the abort"))
	r.join("bob")
	require.NoError(t, r.apiUp())
}

func TestHandoverAbortsOnBadBinary(t *testing.T) {
	r := startRouter(t, build(t, "v1"))
	a := r.join("alice")
	require.NoError(t, os.WriteFile(r.next, []byte("#!/bin/sh\nexit 1\n"), 0o755))
	abortKeepsServing(t, r, r.signal(), a)
}

func TestHandoverChildDiesBeforeListeners(t *testing.T) {
	r := startRouter(t, build(t, "v1"))
	a := r.join("alice")
	r.install(build(t, "fakechild"))
	abortKeepsServing(t, r, r.signal(), a)

	// the router that aborted can still hand over
	r.handover(build(t, "v2"))
	echoes(t, a, []byte("alice after the retry"))
}

func TestHandoverBackToPreviousVersion(t *testing.T) {
	r := startRouter(t, build(t, "v2"))
	a := r.join("alice")
	r.handover(build(t, "v1"))
	r.waitLog("HANDOVER_IN version=v1 from=v2")
	echoes(t, a, []byte("alice on v1"))
	r.handover(build(t, "v2"))
	r.waitLog("HANDOVER_IN version=v2 from=v1")
	echoes(t, a, []byte("alice on v2 again"))
}

// F2 review I1: the next process takes the listeners and dies while the old one waits
// for a handshake it holds. The old process must notice at once, not when the tail
// ends: a join is served and the API answers within 1 s of the death.
func TestHandoverChildDiesInTheTail(t *testing.T) {
	childPid := filepath.Join(t.TempDir(), "child.pid")
	t.Setenv("ZD_FAKECHILD_MODE", "hold")
	t.Setenv("ZD_FAKECHILD_PID", childPid)
	r := startRouter(t, build(t, "v1"))
	held := r.dial()
	hs, login := joinParts("held")
	_, err := held.Write(hs)
	require.NoError(t, err)
	time.Sleep(200 * time.Millisecond) // the old process holds this handshake, so its tail waits

	r.install(build(t, "fakechild"))
	old := r.signal()
	var pid int
	require.Eventually(t, func() bool {
		b, err := os.ReadFile(childPid)
		pid, _ = strconv.Atoi(string(b))
		return err == nil && pid > 0
	}, 10*time.Second, 10*time.Millisecond, "the next process never took the listeners; log:\n%s", r.log())
	require.Eventually(t, func() bool { return r.apiUp() != nil }, 5*time.Second, 10*time.Millisecond,
		"the old process never shut its API down, so it is not in the tail")
	require.NoError(t, syscall.Kill(pid, syscall.SIGKILL))
	died := time.Now()

	require.Eventually(t, func() bool { return r.apiUp() == nil }, time.Second, 20*time.Millisecond,
		"the API did not answer within 1 s of the next process's death; log:\n%s", r.log())
	r.join("bob")
	assert.Less(t, time.Since(died), time.Second, "a join was not served within 1 s of the death")

	_, err = held.Write(login)
	require.NoError(t, err)
	echoes(t, held, []byte("the held join is served by the old process"))
	r.waitLog("HANDOVER_ABORT")
	assert.Equal(t, old, r.pid())
	assert.True(t, strings.HasPrefix(r.handoverResult(), "abort "), "result %q", r.handoverResult())
}

// F2 review M10: a next process that speaks no protocol version in common is refused
// by both sides, end to end.
func TestHandoverRefusesAnIncompatibleChild(t *testing.T) {
	t.Setenv("ZD_FAKECHILD_MODE", "v3")
	r := startRouter(t, build(t, "v1"))
	a := r.join("alice")
	r.install(build(t, "fakechild"))
	abortKeepsServing(t, r, r.signal(), a)
	log := r.log()
	assert.Contains(t, log, "HANDOVER_ABORT reason=the next process was not ready: no shared handover protocol: v1 (min 1, binary v1) and v3 (min 3, binary fakechild-v3)")
	assert.Contains(t, log, "fakechild: no shared handover protocol")
}

// oldSide is the test playing the old process of a handover to a real v1 child.
type oldSide struct {
	ours           *handover.Conn
	raw            int // a duplicate of ours's socket, for shutdown
	cmd            *exec.Cmd
	exited         chan error
	pidfile, self  string
	backend, logAt string
}

func (o *oldSide) logs() string { b, _ := os.ReadFile(o.logAt); return string(b) }

// playOld starts v1 with --adopt-fd 3 and takes it through hello, ready and the
// listeners, so it serves the game and API listeners the test made.
func playOld(t *testing.T) *oldSide {
	dir := t.TempDir()
	o := &oldSide{pidfile: filepath.Join(dir, "router.pid"), logAt: filepath.Join(dir, "router.log"),
		self: strconv.Itoa(os.Getpid()), backend: startBackend(t), exited: make(chan error, 1)}
	require.NoError(t, os.WriteFile(o.pidfile, []byte(o.self), 0o644))
	routes := filepath.Join(dir, "routes.json")
	require.NoError(t, os.WriteFile(routes, fmt.Appendf(nil, `{"mappings":{%q:%q}}`, host, o.backend), 0o644))
	game, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer game.Close()
	api, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer api.Close()
	gameF, err := game.(*net.TCPListener).File()
	require.NoError(t, err)
	apiF, err := api.(*net.TCPListener).File()
	require.NoError(t, err)

	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	o.raw, err = syscall.Dup(fds[0])
	require.NoError(t, err)
	t.Cleanup(func() { _ = syscall.Close(o.raw) })
	theirs := os.NewFile(uintptr(fds[1]), "child")
	o.ours, err = handover.NewConn(os.NewFile(uintptr(fds[0]), "old"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = o.ours.Close() })
	logf, err := os.Create(o.logAt)
	require.NoError(t, err)
	t.Cleanup(func() { _ = logf.Close() })
	_, port, _ := net.SplitHostPort(game.Addr().String())
	o.cmd = exec.Command(build(t, "v1"), "--port="+port, "--api-binding="+api.Addr().String(), "--routes-config="+routes,
		"--handover-pidfile="+o.pidfile, "--handover-result="+filepath.Join(dir, "handover.result"), "--adopt-fd", "3")
	o.cmd.ExtraFiles, o.cmd.Stdout, o.cmd.Stderr = []*os.File{theirs}, logf, logf
	require.NoError(t, o.cmd.Start())
	_ = theirs.Close()
	go func() { o.exited <- o.cmd.Wait() }()
	t.Cleanup(func() {
		_ = o.cmd.Process.Kill()
		if t.Failed() {
			t.Logf("router log:\n%s", o.logs())
		}
	})

	_ = o.ours.SetDeadline(time.Now().Add(20 * time.Second))
	require.NoError(t, o.ours.SendHello(handover.Hello{Version: handover.ProtocolVersion, MinVersion: handover.MinProtocolVersion, BinaryVersion: "test-old"}))
	_, err = o.ours.RecvHello()
	require.NoError(t, err)
	require.NoError(t, o.ours.RecvReady(), "log:\n%s", o.logs())
	require.NoError(t, o.ours.SendListeners([]*os.File{gameF, apiF}, []string{"game", "api"}))
	_ = gameF.Close()
	_ = apiF.Close()
	probe := &router{t: t, api: api.Addr().String()}
	require.Eventually(t, func() bool { return probe.apiUp() == nil }, 5*time.Second, 20*time.Millisecond,
		"the new process does not serve the API it was handed; log:\n%s", o.logs())
	return o
}

// F2 review I4 and M2: this test plays the old process. The new process serves the API
// as soon as it has the listeners; on an error of its own it exits non-zero and leaves
// the pidfile naming the old process.
func TestHandoverChildErrorKeepsThePidfile(t *testing.T) {
	o := playOld(t)
	require.NoError(t, o.ours.SendReady()) // not a message the new process expects now
	select {
	case err := <-o.exited:
		var ee *exec.ExitError
		require.ErrorAs(t, err, &ee, "log:\n%s", o.logs())
		assert.NotZero(t, ee.ExitCode())
	case <-time.After(5 * time.Second):
		t.Fatalf("the new process served on after its own protocol error; log:\n%s", o.logs())
	}
	b, err := os.ReadFile(o.pidfile)
	require.NoError(t, err)
	assert.Equal(t, o.self, strings.TrimSpace(string(b)), "the pidfile must still name the old process")
}

// Controller ruling on I4: when the old process is gone, the receipt for a batch cannot
// be sent, and those players' fds live only in the new process. It adopts the batch
// and serves on.
func TestHandoverAdoptsABatchWhoseReceiptCannotBeSent(t *testing.T) {
	o := playOld(t)

	// one paused session: the player's conn and a backend conn past the login
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	player, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer player.Close()
	front, err := ln.Accept()
	require.NoError(t, err)
	back, err := net.Dial("tcp", o.backend)
	require.NoError(t, err)
	hs, login := joinParts("alice")
	_, err = fmt.Fprintf(back, "PROXY TCP4 1.2.3.4 127.0.0.1 40000 25565\r\n%s%s", hs, login) // as a router sends it
	require.NoError(t, err)
	frontF, err := front.(*net.TCPConn).File()
	require.NoError(t, err)
	backF, err := back.(*net.TCPConn).File()
	require.NoError(t, err)
	_ = front.Close()
	_ = back.Close()

	// the old process is gone: the receipt write fails (EPIPE) whatever the timing
	require.NoError(t, syscall.Shutdown(o.raw, syscall.SHUT_RD))
	require.NoError(t, o.ours.SendSessions([]server.PausedSession{{
		Facts: server.SessionFacts{ClientAddr: "1.2.3.4:40000", ServerAddress: host, ResolvedHost: host,
			BackendHostPort: o.backend, PlayerName: "alice", Began: time.Now()},
		Front: frontF, Back: backF,
	}}))
	_ = frontF.Close()
	_ = backF.Close()
	_ = o.ours.Close()

	echoes(t, player, []byte("still here after the old process died"))
	require.Eventually(t, func() bool {
		b, _ := os.ReadFile(o.pidfile)
		return strings.TrimSpace(string(b)) == strconv.Itoa(o.cmd.Process.Pid)
	}, 5*time.Second, 20*time.Millisecond, "the new process did not take the pidfile; log:\n%s", o.logs())
	select {
	case err := <-o.exited:
		t.Fatalf("the new process exited: %v; log:\n%s", err, o.logs())
	default:
	}
}

// F2 review M10: the old process dies in the tail of a handover, under the real
// supervisor. The next process serves on and takes the pidfile, and the supervisor's
// restart, which finds the ports taken, does not loop.
func TestHandoverOldDiesUnderTheSupervisor(t *testing.T) {
	r := startSupervised(t, build(t, "v1"))
	a := r.join("alice")
	held := r.dial()
	hs, _ := joinParts("held")
	_, err := held.Write(hs)
	require.NoError(t, err)
	time.Sleep(200 * time.Millisecond) // keeps the old process in its tail

	r.install(build(t, "v2"))
	old := r.signal()
	require.Eventually(t, func() bool { return strings.Count(r.log(), "Serving API requests") >= 2 },
		20*time.Second, 10*time.Millisecond, "the next process never served the API; log:\n%s", r.log())
	time.Sleep(500 * time.Millisecond) // alice went over in the main batch; the old process waits for held
	require.NoError(t, syscall.Kill(old, syscall.SIGKILL))

	var pid int
	require.Eventually(t, func() bool { pid = r.pid(); return pid != 0 && pid != old && !gone(pid) },
		10*time.Second, 20*time.Millisecond, "the next process did not take the pidfile; log:\n%s", r.log())
	echoes(t, a, []byte("alice after the old process died"))
	r.join("bob")
	require.NoError(t, r.apiUp())
	time.Sleep(3 * time.Second) // a restart loop shows by now
	assert.LessOrEqual(t, strings.Count(r.log(), "SUPERVISOR_RESTART"), 1, "log:\n%s", r.log())
	assert.Equal(t, pid, r.pid())
	assert.False(t, gone(pid))
}

// F2 re-review N1: the next process dies after its done ack, while the old process
// still waits for its API to shut down. The supervisor (PID 1) must see that death and
// start a router; it must never run out of children, which in a pod restarts the
// container.
func TestHandoverChildDiesAfterDoneUnderTheSupervisor(t *testing.T) {
	r := startSupervised(t, build(t, "v1"))
	// a request that never completes its header holds the old process's API shutdown
	// up to its cap, so the old process outlives the next one's ack by seconds
	hold, err := net.Dial("tcp", r.api)
	require.NoError(t, err)
	defer hold.Close()
	_, err = fmt.Fprintf(hold, "GET /routes HTTP/1.1\r\nHost: x\r\n")
	require.NoError(t, err)

	r.install(build(t, "v2"))
	old := r.signal()
	var next int
	require.Eventually(t, func() bool { next = r.pid(); return next != 0 && next != old }, 20*time.Second, 5*time.Millisecond,
		"the next process did not take the pidfile; log:\n%s", r.log())
	require.False(t, gone(old), "the old process exited before the next one could die in the window")
	require.NoError(t, syscall.Kill(next, syscall.SIGKILL))

	r.waitLog(fmt.Sprintf("SUPERVISOR reaped pid=%d code=137", next))
	r.waitLog("SUPERVISOR_RESTART")
	require.Eventually(t, func() bool { return r.apiUp() == nil }, 20*time.Second, 50*time.Millisecond,
		"no router serves the API; log:\n%s", r.log())
	select {
	case <-r.top:
		t.Fatalf("the supervisor exited; log:\n%s", r.log())
	default:
	}
	assert.NotContains(t, r.log(), "no children left")
}

// F2 review I2 (#1561): the install step reports the handover's own result, at once,
// and makes the binary /zd/current only after an ok.
func TestInstallReportsTheHandoverResult(t *testing.T) {
	r := startRouter(t, build(t, "v1"))
	a := r.join("alice")
	current := filepath.Join(r.dir, "current")
	install := func(from string) (string, error) {
		out, err := exec.Command(build(t, "supervisor"), "install", "--from="+from, "--to="+r.next,
			"--current="+current, "--pidfile="+r.pidfile, "--result="+r.result).CombinedOutput()
		return string(out), err
	}

	bad := filepath.Join(r.dir, "bad")
	require.NoError(t, os.WriteFile(bad, []byte("#!/bin/sh\nexit 1\n"), 0o755))
	t0 := time.Now()
	out, err := install(bad)
	require.Error(t, err, out)
	assert.Contains(t, out, "INSTALL_FAIL the handover aborted:")
	assert.Less(t, time.Since(t0), 20*time.Second)
	_, err = os.Stat(current)
	assert.True(t, os.IsNotExist(err), "an aborted handover's binary became %s", current)

	old := r.pid()
	out, err = install(build(t, "v2"))
	require.NoError(t, err, out)
	assert.Regexp(t, `INSTALL_OK old=`+strconv.Itoa(old)+` new=\d+ ms=\d+ version=v2`, out)
	r.waitTakeover(old)
	want, err := os.ReadFile(build(t, "v2"))
	require.NoError(t, err)
	got, err := os.ReadFile(current)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(want, got), "%s is not the installed binary", current)
	echoes(t, a, []byte("alice after the install"))
}

// Controller ruling on the e2e flake: freeAddr closes the port it picked before the
// router binds it, so another process can take it. The harness starts the router again
// on fresh ports when it reports the address in use.
func TestStartRouterRetriesWhenAPortIsTaken(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer taken.Close()
	picks := 0
	pickAddr = func(t *testing.T) string {
		if picks++; picks == 2 { // the first API address
			return taken.Addr().String()
		}
		return freeAddr(t)
	}
	t.Cleanup(func() { pickAddr = freeAddr })
	r := startRouter(t, build(t, "v1"))
	assert.NotEqual(t, taken.Addr().String(), r.api)
	r.join("alice")
}
