package admin

// REVIEW-5252-DEEP-1 (LOW): the wording of the admin.restore_rollback_override
// audit event when no head newer than the archive's is known.

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// The override event names the newest known head only when it is newer than
// the archive's; otherwise the archive is behind by seal order alone, and the
// event must not claim a head that reaches past the archive's own.
func TestRollbackOverrideEventText(t *testing.T) {
	newer := rollbackOverrideEventText(rollbackCheckOutcome{knownHead: 500, archiveHead: 100})
	assert.Contains(t, newer, "reaches through audit event #500 (archive head #100)")
	assert.Contains(t, newer, "--allow-rollback was used")

	same := rollbackOverrideEventText(rollbackCheckOutcome{knownHead: 100, archiveHead: 100})
	assert.Contains(t, same, "by seal order")
	assert.Contains(t, same, "archive head #100")
	assert.Contains(t, same, "--allow-rollback was used")
	assert.NotContains(t, same, "reaches through audit event", "no newer head is known, so the event must not claim one")
}
