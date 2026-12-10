//go:build linux

// mc-router-supervisor is PID 1 in the mc-router container (zero-drop roll, spec A1).
// A handover makes the old router exit while the new one carries on, so PID 1 must
// outlive any one router: it reaps every child and orphan, forwards SIGINT and SIGTERM
// to the live router, and exits once no child is left.
//
//	mc-router-supervisor [--pidfile f] [--current f] -- /mc-router <args>
//	mc-router-supervisor install [--from /mc-router] [--to /zd/next] [--current /zd/current] [--pidfile f]
//
// install runs in an ephemeral container (kubectl debug --target) that shares the
// router's process namespace and its emptyDir.
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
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

// supervise returns the exit code of the last process it reaped.
func supervise(argv []string, pidfile, current string) int {
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0); e != 0 {
		log.Printf("SUPERVISOR subreaper: %v", e)
	}
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigs)

	image, err := exec.LookPath(argv[0])
	if err != nil {
		log.Printf("SUPERVISOR %v", err)
		return 127
	}
	child, err := start(image, argv)
	if err != nil {
		log.Printf("SUPERVISOR start: %v", err)
		return 127
	}
	var mu sync.Mutex
	stopping := false
	go func() {
		for s := range sigs {
			mu.Lock()
			stopping = true
			target := child
			mu.Unlock()
			if pid, err := readPid(pidfile); err == nil {
				target = pid
			}
			log.Printf("SUPERVISOR forward %v to pid=%d", s, target)
			_ = syscall.Kill(target, s.(syscall.Signal))
		}
	}()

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
		restart := code != 0 && !stopping && routerDied(pid, child, pidfile)
		mu.Unlock()
		if !restart {
			continue
		}
		time.Sleep(restartDelay)
		bin := image
		if isExecutable(current) {
			bin = current
		}
		next, err := start(bin, argv)
		if err != nil && bin != image {
			log.Printf("SUPERVISOR start %s: %v; falling back to %s", bin, err, image)
			bin = image
			next, err = start(bin, argv)
		}
		if err != nil {
			log.Printf("SUPERVISOR restart: %v", err)
			continue
		}
		log.Printf("SUPERVISOR_RESTART binary=%s pid=%d", bin, next)
		mu.Lock()
		child = next
		mu.Unlock()
	}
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
	wait := fs.Duration("wait", 90*time.Second, "how long to wait for the new router's pid")
	_ = fs.Parse(args)
	t0 := time.Now()
	old, pid, err := install(*from, *to, *current, *pidfile, *wait)
	if err != nil {
		fmt.Printf("INSTALL_FAIL %v\n", err)
		return 1
	}
	fmt.Printf("INSTALL_OK old=%d new=%d ms=%d\n", old, pid, time.Since(t0).Milliseconds())
	return 0
}

func install(from, to, current, pidfile string, wait time.Duration) (old, pid int, err error) {
	if err := copyExec(from, to); err != nil {
		return 0, 0, err
	}
	if old, err = readPid(pidfile); err != nil {
		return 0, 0, err
	}
	if err := syscall.Kill(old, syscall.SIGUSR2); err != nil {
		return old, 0, fmt.Errorf("signal pid %d: %w", old, err)
	}
	for t0 := time.Now(); ; time.Sleep(50 * time.Millisecond) {
		if pid, err = readPid(pidfile); err == nil && pid != old {
			// the new binary serves now: a crash restarts it, not the image's
			return old, pid, copyExec(to, current)
		}
		if time.Since(t0) > wait {
			return old, 0, fmt.Errorf("pid %d still in %s after %v (see the router log for HANDOVER_ABORT)", old, pidfile, wait)
		}
	}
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
