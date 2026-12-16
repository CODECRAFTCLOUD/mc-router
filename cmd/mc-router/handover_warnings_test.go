package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/itzg/mc-router/botguard"
	"github.com/stretchr/testify/assert"
)

// Re-review 2, R2-1: the handover runbook's gate 3 greps the router log for
// these exact texts (docs/runbooks/2026-12-10-mc-router-handover.md, step 4),
// so each warning keeps them as its prefix.
func TestHandoverWarningsKeepTheRunbookTexts(t *testing.T) {
	assert.True(t, strings.HasPrefix(saveWarning, "handover: could not save the bot-join state"), saveWarning)
	for _, err := range []error{errors.New("the state read: down"), fmt.Errorf("%w: down", botguard.ErrRestoredButNotSaved)} {
		w := reloadWarning(err)
		assert.True(t, strings.HasPrefix(w, "handover: could not reload the bot-join state"), w)
	}
}

// Re-review 2, R2-5: a failed closing save is not reported as a failed restore.
func TestReloadWarningSaysWhichStepFailed(t *testing.T) {
	failedRead := reloadWarning(errors.New("the state read: down"))
	assert.Contains(t, failedRead, "restores on each server's first join")
	failedSave := reloadWarning(fmt.Errorf("%w: the state write: down", botguard.ErrRestoredButNotSaved))
	assert.NotContains(t, failedSave, "first join")
	assert.Contains(t, failedSave, "was restored")
}
