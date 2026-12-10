//go:build !linux

package main

import (
	"context"
	"errors"
	"os"
	"sync"

	"github.com/itzg/mc-router/server"
	"github.com/sirupsen/logrus"
)

// Handing over sockets needs Linux (SCM_RIGHTS and the prod pod).
var handoverSignals []os.Signal

func runHandover(context.Context, *server.Server, *CliConfig) error {
	return errors.ErrUnsupported
}

func adopt(context.Context, *CliConfig, int, *sync.WaitGroup) *server.Server {
	logrus.Fatal("--adopt-fd: an in-place handover needs Linux")
	return nil
}
