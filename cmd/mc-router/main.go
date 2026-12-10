package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/itzg/go-flagsfiller"
	"github.com/itzg/mc-router/server"
	"github.com/sirupsen/logrus"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

// cliArgs are this process's arguments without --adopt-fd; a handover starts the next
// binary with them.
var cliArgs []string

func showVersion() {
	fmt.Printf("%v, commit %v, built at %v", version, commit, date)
}

type CliConfig struct {
	Version  bool         `usage:"Output version and exit"`
	Debug    bool         `usage:"Enable debug logs"`
	Trace    bool         `usage:"Enable trace logs"`
	LogLevel logrus.Level `usage:"Set a specific log filtering level, such as debug, info, warn, error\nIgnored when --debug or --trace is used" default:"info"`

	// In-place upgrade (uniz fork): SIGUSR2 hands the listeners and the open
	// connections to the next binary.
	HandoverNext    string `default:"/zd/next" usage:"The [path] of the binary that SIGUSR2 starts and hands this router's listeners and connections to"`
	HandoverPidfile string `default:"/zd/router.pid" usage:"The [path] this process writes its pid to, on start and after it takes over in a handover"`
	HandoverResult  string `default:"/zd/handover.result" usage:"The [path] a handover writes its outcome to (ok or abort), for the install step"`

	ServerConfig server.Config `flatten:"true"`
}

func main() {
	adoptFd, args := takeAdoptFd(os.Args[1:])
	cliArgs = args
	var cliConfig CliConfig
	if err := flagsfiller.New(flagsfiller.WithEnv("")).Fill(flag.CommandLine, &cliConfig); err != nil {
		logrus.Fatal(err)
	}
	_ = flag.CommandLine.Parse(args) // exits on an error

	if cliConfig.Version {
		showVersion()
		os.Exit(0)
	}

	if cliConfig.Trace {
		logrus.SetLevel(logrus.TraceLevel)
		logrus.Trace("Trace logs enabled")
	} else if cliConfig.Debug {
		logrus.SetLevel(logrus.DebugLevel)
		logrus.Debug("Debug logs enabled")
	} else {
		logrus.SetLevel(cliConfig.LogLevel)
	}
	logrus.WithField("version", version).WithField("pid", os.Getpid()).Info("mc-router starting")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, append([]os.Signal{syscall.SIGHUP}, handoverSignals...)...)

	var wg sync.WaitGroup
	var s *server.Server
	if adoptFd >= 0 {
		s = adopt(ctx, &cliConfig, adoptFd, &wg)
	} else {
		var err error
		s, err = server.NewServer(ctx, &cliConfig.ServerConfig)
		if err != nil {
			logrus.WithError(err).Fatal("Could not setup server")
		}
		wg.Go(s.Run)
		writePidfile(cliConfig.HandoverPidfile)
	}

signalsLoop:
	for {
		select {
		case <-ctx.Done():
			break signalsLoop

		case sig := <-signals:
			switch {
			case sig == syscall.SIGHUP:
				s.ReloadConfig()

			case slices.Contains(handoverSignals, sig):
				if err := runHandover(ctx, s, &cliConfig); err != nil {
					logrus.Warnf("HANDOVER_ABORT reason=%v", err)
					continue
				}
				os.Exit(0)

			default:
				logrus.WithField("signal", sig).Warn("Received unexpected signal")
			}
		}
	}

	logrus.Info("Stopping")
	wg.Wait()
}

// takeAdoptFd removes the hidden --adopt-fd flag, which a handover sets on the next
// process, and returns its value (-1 when absent) and the other arguments.
func takeAdoptFd(args []string) (int, []string) {
	fd, rest := -1, make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		name, val, hasVal := strings.Cut(strings.TrimLeft(args[i], "-"), "=")
		if !strings.HasPrefix(args[i], "-") || name != "adopt-fd" {
			rest = append(rest, args[i])
			continue
		}
		if !hasVal && i+1 < len(args) {
			i++
			val = args[i]
		}
		n, err := strconv.Atoi(val)
		if err != nil {
			logrus.Fatalf("--adopt-fd %q: %v", val, err)
		}
		fd = n
	}
	return fd, rest
}

// writePidfile records this process as the live router.
func writePidfile(path string) {
	if err := writeAtomic(path, strconv.Itoa(os.Getpid())); err != nil {
		logrus.WithError(err).WithField("pidfile", path).Warn("Could not write the pidfile; an in-place upgrade cannot find this process")
	}
}

// writeAtomic writes data to path through a temp file and a rename, so a reader never
// sees a partial file. An empty path writes nothing.
func writeAtomic(path, data string) error {
	if path == "" {
		return nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(data), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
