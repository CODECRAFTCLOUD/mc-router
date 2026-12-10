//go:build !unix

package server

import (
	"errors"
	"os"
	"syscall"
)

// dupFile: handing sockets over as fds needs unix.
func dupFile(syscall.Conn, string) (*os.File, error) {
	return nil, errors.ErrUnsupported
}
