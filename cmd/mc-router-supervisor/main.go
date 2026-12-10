//go:build linux

// mc-router-supervisor is PID 1 in the mc-router container (zero-drop roll, spec A1).
// A handover makes the old router exit while the new one carries on, so PID 1 must
// outlive any one router: it reaps every child and orphan, forwards SIGINT and SIGTERM
// to the routers, ignores SIGHUP, and exits once no child is left.
//
//	mc-router-supervisor [--pidfile f] [--current f] -- /mc-router <args>
//	mc-router-supervisor install [--from /mc-router] [--to /zd/next] [--current /zd/current] [--pidfile f] [--result f]
//
// install runs in an ephemeral container (kubectl debug --target) that shares the
// router's process namespace and its emptyDir.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "install" {
		os.Exit(runInstall(os.Args[2:]))
	}
	os.Exit(runSupervise(os.Args[1:]))
}

func runSupervise(args []string) int {
	fs := flag.NewFlagSet("mc-router-supervisor", flag.ExitOnError)
	pidfile := fs.String("pidfile", "/zd/router.pid", "the router's pidfile; signals go to that pid")
	current := fs.String("current", "/zd/current", "the newest installed router binary, restarted after a crash")
	_ = fs.Parse(args)
	if fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mc-router-supervisor [--pidfile f] [--current f] -- /mc-router <args>")
		return 2
	}
	return supervise(fs.Args(), *pidfile, *current)
}

// prSetChildSubreaper: orphans of our descendants come to us even when we are not PID 1
// (a shared pod process namespace, or a unit test).
const prSetChildSubreaper = 36

// restartDelay keeps a router that crashes at once from spinning a core.
const restartDelay = time.Second

// An installed binary that exits within quickExit of its start quickExits times in a
// row counts as failing to start (spec A6, #1562): the image's binary runs instead
// until a handover brings in a router or the container restarts.
const (
	quickExit  = 10 * time.Second
	quickExits = 3
)

// supervise returns the exit code of the last process it reaped.
func supervise(argv []string, pidfile, current string) int {
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0); e != 0 {
		log.Printf("SUPERVISOR subreaper: %v", e)
	}
	sigs := make(chan os.Signal, 4)
	// SIGHUP too: unhandled, it would end PID 1 and the container (F2 review M7)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(sigs)

	image, err := exec.LookPath(argv[0])
	if err != nil {
		log.Printf("SUPERVISOR %v", err)
		return 127
	}
	// The emptyDir outlives a container restart, so a pidfile there names the previous
	// container's router, whose pid may be live in this pid namespace: it must not stand
	// for a router of this container.
	if pidfile != "" {
		_ = os.Remove(pidfile)
	}
	// /zd/current first, as on a restart: the emptyDir outlives a container restart, and
	// a crash must not revert the node to the image's logic (spec A6, controller ruling)
	bin, child, err := startRouter(image, current, argv)
	if err != nil {
		log.Printf("SUPERVISOR start: %v", err)
		return 127
	}
	var mu sync.Mutex
	var stopSig syscall.Signal // the SIGTERM or SIGINT being forwarded; 0 until one comes
	go func() {
		for s := range sigs {
			sig := s.(syscall.Signal)
			if sig == syscall.SIGHUP {
				// caught, so PID 1 lives on; not forwarded: the router's reload is for a
				// routes file, which the prod router does not have
				log.Printf("SUPERVISOR ignored SIGHUP")
				continue
			}
			mu.Lock()
			stopSig = sig
			mu.Unlock()
			forward(sig, routers(pidfile)...)
		}
	}()

	fromCurrent := map[int]time.Time{} // routers started from current, with their start
	if bin != image {
		fromCurrent[child] = time.Now()
	}
	// every router this supervisor started, kept for the container's life: only a pid it
	// never started can have come by a handover (F2 re-review P1). shortcut: a handover
	// router that reuses the pid of a dead router of ours is not adopted; needs a pid wrap.
	mine := map[int]bool{child: true}
	adopted := 0 // the last router taken over by a handover
	quick, useImage := 0, false
	code := 0
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, 0, nil)
		switch {
		case err == syscall.EINTR:
			continue
		case err == syscall.ECHILD:
			log.Printf("SUPERVISOR no children left, exit %d", code)
			return code
		case err != nil:
			log.Printf("SUPERVISOR wait4: %v", err)
			return 1
		}
		code = ws.ExitStatus()
		if ws.Signaled() {
			code = 128 + int(ws.Signal())
		}
		log.Printf("SUPERVISOR reaped pid=%d code=%d", pid, code)

		mu.Lock()
		sig := stopSig
		restart := code != 0 && sig == 0 && routerDied(pid, child, pidfile)
		mu.Unlock()
		if sig != 0 {
			// a router taking over in a handover is ours only once the old one has
			// exited, so it gets the signal now (F2 review M5)
			forward(sig, routers(pidfile)...)
		}
		if at, ok := fromCurrent[pid]; ok {
			delete(fromCurrent, pid)
			if code != 0 && time.Since(at) < quickExit {
				quick++
			} else {
				quick = 0
			}
			if quick >= quickExits && !useImage {
				useImage = true
				log.Printf("SUPERVISOR_FALLBACK binary=%s: %s exited within %v of its start %d times in a row; the image's binary runs until a handover or a container restart",
					image, current, quickExit, quick)
			}
		}
		// A router in the pidfile that this supervisor did not start came by a handover:
		// crashes of /zd/current before it no longer count, and a fallback ends (#1562).
		// After the count, so an exit beside the handover (EADDRINUSE) does not count;
		// alive or not, so a reap that comes before the pidfile write is caught up later.
		if named, err := readPid(pidfile); err == nil && named != adopted && !mine[named] {
			adopted, quick, useImage = named, 0, false
			log.Printf("SUPERVISOR adopted pid=%d by handover", named)
		}
		if !restart {
			continue
		}
		time.Sleep(restartDelay)
		from := current
		if useImage {
			from = ""
		}
		bin, next, err := startRouter(image, from, argv)
		if err != nil {
			log.Printf("SUPERVISOR restart: %v", err)
			continue
		}
		log.Printf("SUPERVISOR_RESTART binary=%s pid=%d", bin, next)
		mine[next] = true
		if bin != image {
			fromCurrent[next] = time.Now()
		}
		mu.Lock()
		child = next
		mu.Unlock()
	}
}

// startRouter starts current when it is an executable, else image; a failed start of
// current falls back to image. It returns the binary that runs.
func startRouter(image, current string, argv []string) (string, int, error) {
	if current != "" && isExecutable(current) {
		pid, err := start(current, argv)
		if err == nil {
			return current, pid, nil
		}
		log.Printf("SUPERVISOR start %s: %v; falling back to %s", current, err, image)
	}
	pid, err := start(image, argv)
	return image, pid, err
}

// start runs bin with argv's arguments. ForkExec, not os/exec: Wait4(-1) in supervise
// reaps every child, which would race cmd.Wait.
func start(bin string, argv []string) (int, error) {
	args := append([]string{bin}, argv[1:]...)
	pid, err := syscall.ForkExec(bin, args, &syscall.ProcAttr{Env: os.Environ(), Files: []uintptr{0, 1, 2}})
	if err == nil {
		log.Printf("SUPERVISOR started pid=%d %s", pid, strings.Join(args, " "))
	}
	return pid, err
}

// routerDied reports whether pid was the live router (the direct child or the pidfile's
// pid) and no other router took over: during a handover the next process is neither
// until it writes the pidfile, and the old one exits after it did.
func routerDied(pid, child int, pidfile string) bool {
	live, err := readPid(pidfile)
	switch {
	case err == nil && live == pid:
		return true
	case err == nil && syscall.Kill(live, 0) == nil:
		return false // the pidfile's router is alive
	default:
		return pid == child
	}
}

// routers lists every router this supervisor knows: its own children (the router it
// started, and one that took over once the router before it exited) and the pidfile's.
func routers(pidfile string) []int {
	pids := children()
	if pid, err := readPid(pidfile); err == nil && !slices.Contains(pids, pid) {
		pids = append(pids, pid)
	}
	return pids
}

// children lists the processes whose parent is this one, from /proc.
func children() []int {
	ents, _ := os.ReadDir("/proc")
	self := strconv.Itoa(os.Getpid())
	var out []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// pid (comm) state ppid ...; comm may hold spaces and parentheses
		f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
		if len(f) > 1 && f[1] == self {
			out = append(out, pid)
		}
	}
	return out
}

func forward(sig syscall.Signal, pids ...int) {
	for _, pid := range pids {
		if pid > 1 && pid != os.Getpid() {
			log.Printf("SUPERVISOR forward %v to pid=%d", sig, pid)
			_ = syscall.Kill(pid, sig)
		}
	}
}

func isExecutable(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0
}

func readPid(pidfile string) (int, error) {
	if pidfile == "" {
		return 0, fmt.Errorf("no pidfile")
	}
	b, err := os.ReadFile(pidfile)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}

func runInstall(args []string) int {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	from := fs.String("from", "/mc-router", "the router binary to install: this image's")
	to := fs.String("to", "/zd/next", "the router's --handover-next path")
	current := fs.String("current", "/zd/current", "where the installed binary goes once it serves")
	pidfile := fs.String("pidfile", "/zd/router.pid", "the router's pidfile")
	result := fs.String("result", "/zd/handover.result", "the router's --handover-result")
	wait := fs.Duration("wait", 10*time.Minute, "the cap on waiting for the handover's result; only a hung router reaches it")
	_ = fs.Parse(args)
	t0 := time.Now()
	old, r, err := install(*from, *to, *current, *pidfile, *result, *wait)
	if err != nil {
		fmt.Printf("INSTALL_FAIL %v\n", err)
		return 1
	}
	fmt.Printf("INSTALL_OK old=%d new=%d ms=%d version=%s\n", old, r.pid, time.Since(t0).Milliseconds(), r.version)
	return 0
}

// pidfileWait is how long install waits for the router's pidfile, which the first
// router writes a moment after a container start. A variable for the tests.
var pidfileWait = 60 * time.Second

// install hands the router over to from, and waits for the result the old router
// writes when the handover ends (#1561): the old binary's timings decide how long that
// takes, and install comes from the new image, so it cannot know them.
func install(from, to, current, pidfile, result string, wait time.Duration) (old int, r handoverResult, err error) {
	if err := copyExec(from, to); err != nil {
		return 0, r, err
	}
	// The pidfile is missing, or names a router that died (ESRCH), during the
	// supervisor's restart window: wait for the next router's pid.
	var start time.Time
	for deadline := time.Now().Add(pidfileWait); ; time.Sleep(250 * time.Millisecond) {
		if old, err = readPid(pidfile); err == nil {
			if old == 1 {
				// a router with no supervisor: the handover's exit would end the container
				return 0, r, fmt.Errorf("reason=pid1: %s names PID 1, a router with no supervisor", pidfile)
			}
			start = time.Now()
			if err = syscall.Kill(old, syscall.SIGUSR2); err == nil {
				break
			}
			if !errors.Is(err, syscall.ESRCH) {
				return old, r, fmt.Errorf("signal pid %d: %w", old, err)
			}
			err = fmt.Errorf("pid %d: %w", old, err)
		}
		if time.Now().After(deadline) {
			return 0, r, fmt.Errorf("reason=no-pidfile: no live router pid in %s after %v: %w", pidfile, pidfileWait, err)
		}
	}
	for ; ; time.Sleep(100 * time.Millisecond) {
		// looked at before the result: a router writes its result and then exits. Gone
		// means reaped, which the supervisor (PID 1) does at once.
		gone := errors.Is(syscall.Kill(old, 0), syscall.ESRCH)
		// a result from an earlier install is older than this one's start
		if r, err = readResult(result); err == nil && r.at > start.UnixNano() {
			if !r.ok {
				return old, r, fmt.Errorf("the handover aborted: %s", r.reason)
			}
			// the new binary serves now: a crash restarts it, not the image's
			return old, r, copyExec(to, current)
		}
		if gone {
			return old, r, fmt.Errorf("reason=old-exited: pid %d exited without writing a handover result (see the router log)", old)
		}
		if time.Since(start) > wait {
			return old, r, fmt.Errorf("no handover result in %s after %v; pid %d may be hung (see the router log)", result, wait, old)
		}
	}
}

// handoverResult is the line the old router writes to --handover-result:
// "ok at=<unix ns> pid=<new pid> version=<new binary> from=<old binary>" or
// "abort at=<unix ns> reason=<text>".
type handoverResult struct {
	ok      bool
	at      int64
	pid     int
	version string
	reason  string
}

func readResult(path string) (handoverResult, error) {
	var r handoverResult
	b, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	status, rest, _ := strings.Cut(strings.TrimSpace(string(b)), " ")
	if status != "ok" && status != "abort" {
		return r, fmt.Errorf("unknown handover result %q", b)
	}
	r.ok = status == "ok"
	head, reason, _ := strings.Cut(rest, "reason=")
	r.reason = reason
	for _, kv := range strings.Fields(head) {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case "at":
			r.at, _ = strconv.ParseInt(v, 10, 64)
		case "pid":
			r.pid, _ = strconv.Atoi(v)
		case "version":
			r.version = v
		}
	}
	return r, nil
}

// copyExec writes src to dst through a temp file and a rename: dst may be a running
// router's own binary, which cannot be opened for writing (ETXTBSY).
func copyExec(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}
