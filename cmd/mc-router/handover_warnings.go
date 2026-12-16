package main

import (
	"errors"

	"github.com/itzg/mc-router/botguard"
)

// The handover runbook's gate 3 greps the router log for these two prefixes
// (docs/runbooks/2026-12-10-mc-router-handover.md, step 4): keep them as they are.
const (
	saveWarningPrefix   = "handover: could not save the bot-join state"
	reloadWarningPrefix = "handover: could not reload the bot-join state"
)

// saveWarning is logged with SaveNow's error, which names the write that failed.
const saveWarning = saveWarningPrefix +
	" (the error names the write that failed); a lost state write means the next process restores the last periodic save"

// reloadWarning is logged with Reload's error and says which step failed.
func reloadWarning(err error) string {
	if errors.Is(err, botguard.ErrRestoredButNotSaved) {
		return reloadWarningPrefix + " fully: the state was restored, but the save after it failed (the error names the write)"
	}
	return reloadWarningPrefix + " (the error names the read that failed); it restores on each server's first join"
}
