package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTakeAdoptFd(t *testing.T) {
	for _, tc := range []struct {
		in   []string
		fd   int
		rest []string
	}{
		{[]string{"--port=1", "--adopt-fd", "3"}, 3, []string{"--port=1"}},
		{[]string{"-adopt-fd=4", "--api-binding", "x"}, 4, []string{"--api-binding", "x"}},
		{[]string{"--port", "25565"}, -1, []string{"--port", "25565"}},
	} {
		fd, rest := takeAdoptFd(tc.in)
		assert.Equal(t, tc.fd, fd, "%v", tc.in)
		assert.Equal(t, tc.rest, rest, "%v", tc.in)
	}
}
