//go:build unix

// fakechild stands in for a next binary that says ready and then dies before it takes
// the listeners (TestHandoverChildDiesBeforeListeners). It lives on briefly, so the old
// process writes the listeners and the sessions into the socket before it dies.
package main

import (
	"os"
	"time"

	"github.com/itzg/mc-router/handover"
)

func main() {
	c, err := handover.NewConn(os.NewFile(3, "handover"))
	if err != nil {
		os.Exit(2)
	}
	if c.SendHello(handover.Hello{Version: handover.ProtocolVersion, MinVersion: handover.MinProtocolVersion, BinaryVersion: "fakechild"}) != nil {
		os.Exit(2)
	}
	if _, err := c.RecvHello(); err != nil {
		os.Exit(2)
	}
	_ = c.SendReady()
	time.Sleep(300 * time.Millisecond)
	os.Exit(0)
}
