//go:build unix

// fakechild stands in for a next binary in the handover e2e tests. The router passes
// its environment on, so ZD_FAKECHILD_MODE picks what it does:
//
//   - "" (TestHandoverChildDiesBeforeListeners): says ready and dies before it takes
//     the listeners. It lives on briefly, so the old process writes the listeners and
//     the sessions into the socket before it dies.
//   - "hold" (TestHandoverChildDiesInTheTail): takes the listeners, writes its pid to
//     ZD_FAKECHILD_PID, and holds them without serving until it is killed.
//   - "v3" (TestHandoverRefusesAnIncompatibleChild): speaks only protocol v3.
package main

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/itzg/mc-router/handover"
)

func main() {
	c, err := handover.NewConn(os.NewFile(3, "handover"))
	if err != nil {
		os.Exit(2)
	}
	mode := os.Getenv("ZD_FAKECHILD_MODE")
	hello := handover.Hello{Version: handover.ProtocolVersion, MinVersion: handover.MinProtocolVersion, BinaryVersion: "fakechild"}
	if mode == "v3" {
		hello = handover.Hello{Version: 3, MinVersion: 3, BinaryVersion: "fakechild-v3"}
	}
	if c.SendHello(hello) != nil {
		os.Exit(2)
	}
	theirs, err := c.RecvHello()
	if err != nil {
		os.Exit(2)
	}
	if _, err := handover.Agree(hello, theirs); err != nil {
		fmt.Fprintln(os.Stderr, "fakechild:", err)
		os.Exit(1)
	}
	_ = c.SendReady()
	if mode != "hold" {
		time.Sleep(300 * time.Millisecond)
		os.Exit(0)
	}
	if _, _, err := c.RecvListeners(); err != nil {
		os.Exit(2)
	}
	_ = os.WriteFile(os.Getenv("ZD_FAKECHILD_PID"), []byte(strconv.Itoa(os.Getpid())), 0o644)
	for {
		if _, err := c.Next(); err != nil {
			os.Exit(0)
		}
		c.Discard()
	}
}
