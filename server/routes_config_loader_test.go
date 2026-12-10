package server

import (
	"testing"

	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
)

// F2 rulings: SIGHUP reloads the routes config file; a router started without one (the
// prod case) has no loader, and a SIGHUP must be a logged no-op, never a crash.
func TestReloadWithoutARoutesConfigFileIsANoOp(t *testing.T) {
	hook := logrustest.NewGlobal()
	defer hook.Reset()
	var loader *RoutesConfigLoader
	assert.NotPanics(t, func() { assert.NoError(t, loader.Reload()) })
	assert.Contains(t, hook.LastEntry().Message, "no routes config file to re-load")
}
