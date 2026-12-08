//go:build !windows

// lock_bypass_note_test.go — the --force lock-bypass note on every admin audit row names the
// kind of failure, not the acquisition error (errtext_rows_test.go has the sibling row tests;
// this one is separate because lockBypassReason is new).
package admin

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keyorixhq/keyorix/internal/serverguard"
)

func TestLockBypassNote_NamesTheKindNotTheError(t *testing.T) {
	cause := errors.New("pq: password authentication failed: postgres://keyorix:" + rowCanary + "@db.internal")
	oldBypass, oldKind := lockBypass, lockBypassKind
	t.Cleanup(func() { lockBypass, lockBypassKind = oldBypass, oldKind })
	lockBypass, lockBypassKind = cause.Error(), lockBypassReason(serverguard.IsLockHeld(cause))

	note := withLockBypassNote("keyorix-server admin migrate")
	assert.Contains(t, note, "WITHOUT the exclusive database lock", "the bypass is still recorded")
	assert.Contains(t, note, "could not be acquired")
	assert.NotContains(t, note, rowCanary)
	assert.NotContains(t, note, "password authentication")
	assert.Contains(t, lockBypass, rowCanary, "the console and refusal messages keep the cause")

	// A caller that set lockBypass without the kind still gets fixed wording.
	lockBypassKind = ""
	assert.NotContains(t, withLockBypassNote("x"), rowCanary)
}
