// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import (
	"fmt"
	"strings"
)

func init() {
	// AUDIT-FAILCLOSED-ACCOUNTS-1 (#4718, ask 4718-setup-consume-split (a)): the
	// password-setup consume's first commit revokes every PAT and session with a
	// pending_audit_events record of its owed user.credentials_revoked row
	// (runOwedAuditMutation). When that commit lands and reports an error
	// (WithTransaction#1 effect-then-error) the consume fails like a dead link
	// (oracle_a_by_design_entry_setup_consume_split_test.go) and the record is left
	// for BackfillPendingAuditEvents: it is never appended for a call reported as
	// failed. The answer is the dead link's, so the per-IP slot stays charged
	// (LoginAttempt), as on every other post-verdict failure of this op. acceptState
	// pins that end state: the pre-fault pending rows plus at most that one record, and
	// the pre-fault login attempts plus at most the one charged slot. Every other table
	// is still compared by oracle (d) (old or new state, never a mix). The row is keyed
	// on (op, method), so it covers every WithTransaction of this op (commit 2, its
	// savepoint, the settle); acceptState bounds all of them the same way, and only
	// commit 1's lost acknowledgement leaves either extra row. Proving test:
	// internal/core/TestCompleteSetup_FaultAtAnyWriteLeavesNothingAndTheLinkStillWorks
	// (mfa=*/WithTransaction#1/effect-then-error).
	registerEffectThenErrorExclusion("post_auth_setup_consume_withtransaction", effectThenErrorExclusion{
		op: "REST POST /auth/setup/consume", method: "WithTransaction", tables: []string{"PendingAuditEvent", "LoginAttempt"},
		acceptState: setupConsumeOwedRecordOnly,
	})
}

// setupConsumeOwedRecordOnly accepts a PendingAuditEvent table that is the pre-fault
// one plus at most one user.credentials_revoked record, and a LoginAttempt table that
// is the pre-fault one plus at most one row (the charged slot).
func setupConsumeOwedRecordOnly(before, after dbSnapshot) string {
	if gone := multisetMinus(before.Tables["LoginAttempt"].Rows, after.Tables["LoginAttempt"].Rows); len(gone) > 0 {
		return fmt.Sprintf("%d login attempt(s) of the pre-fault state are gone", len(gone))
	}
	if n := len(multisetMinus(after.Tables["LoginAttempt"].Rows, before.Tables["LoginAttempt"].Rows)); n > 1 {
		return fmt.Sprintf("%d login attempts recorded, at most the one charged slot is expected", n)
	}
	extra := multisetMinus(after.Tables["PendingAuditEvent"].Rows, before.Tables["PendingAuditEvent"].Rows)
	if gone := multisetMinus(before.Tables["PendingAuditEvent"].Rows, after.Tables["PendingAuditEvent"].Rows); len(gone) > 0 {
		return fmt.Sprintf("%d pending audit event(s) of the pre-fault state are gone", len(gone))
	}
	if len(extra) > 1 {
		return fmt.Sprintf("%d pending audit events queued, at most the one owed user.credentials_revoked record is expected", len(extra))
	}
	for _, row := range extra {
		if !strings.Contains(row, `"user.credentials_revoked"`) {
			return "the queued pending audit event is not the owed user.credentials_revoked record: " + row
		}
	}
	return ""
}
