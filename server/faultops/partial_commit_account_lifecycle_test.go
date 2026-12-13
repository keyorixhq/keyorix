package faultops

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// GUARD-ENFORCE-TAILS-2 item 4 (#5335): the partial-commit assertions for the ops
// zz_account_lifecycle_ops_catalog_test.go registers. Each op's own write is driven
// commit-then-error (a lost acknowledgement: everything committed, the caller is told
// it failed) and with a plain error (a rollback); the generic oracles must find neither
// a state that matches neither side nor an audit row without its effect.
var accountLifecycleOps = []struct{ op, method string }{
	{"REST POST /api/v1/audit/anomalies/{id}/acknowledge", "WithTransaction"},
	{"REST POST /api/v1/users/{id}/resend-setup-link", "WithTransaction"},
	{"REST POST /api/v1/projects/{id}/break-glass/{activationId}/review", "WithTransaction"},
	{"REST POST /api/v1/projects/{id}/invitations/{invitationId}/resend", "WithTransaction"},
}

var auditCheckpointOps = []string{
	"REST POST /api/v1/audit/checkpoint",
	"GRPC keyorix.v1.AuditService.WriteAuditCheckpoint",
}

// A rolled-back checkpoint write changes nothing and is answered as an error.
func TestPartialCommit_AuditCheckpointRolledBackChangesNothing(t *testing.T) {
	for _, op := range auditCheckpointOps {
		t.Run(op, func(t *testing.T) {
			in, outcome, why := driveFaultCase(t, op, "CreateAuditCheckpoint", 1, faultstorage.KindError)
			require.Equal(t, driveObserved, outcome, "premise: the fault must fire: %s", why)
			require.False(t, in.result.Success, "a rolled-back checkpoint is an error: %s", in.result.Detail)
			sink := &driveSink{t: t}
			checkOraclesReporting(sink, in)
			require.Empty(t, sink.findings, "no oracle may flag a rolled-back checkpoint")
		})
	}
}

// KNOWN GAP, pinned as it is (not as it should be): a CreateAuditCheckpoint whose
// commit succeeds but whose acknowledgement is lost (writeAuditCheckpointLocked,
// internal/core/audit_checkpoint.go) answers an error while the checkpoint row is
// committed, and returns before advanceAuditHighWater: the anti-rollback high-water
// mark (SystemMetadata) stays behind the committed checkpoint until the next
// checkpoint write. Oracle (d) flags exactly this state (neither before nor reference).
// Fixing it is a core change outside GUARD-ENFORCE-TAILS-2; when it lands this test must
// flip to "answers success, high-water advanced" and the oracle-clean assertion.
func TestPartialCommit_AuditCheckpointLostAckLeavesHighWaterBehind(t *testing.T) {
	for _, op := range auditCheckpointOps {
		t.Run(op, func(t *testing.T) {
			in, outcome, why := driveFaultCase(t, op, "CreateAuditCheckpoint", 1, faultstorage.KindEffectThenError)
			require.Equal(t, driveObserved, outcome, "premise: the fault must fire: %s", why)
			require.False(t, in.result.Success, "the lost-ack checkpoint is answered as an error today: %s", in.result.Detail)
			require.Equal(t, 1, len(in.after.Tables["AuditCheckpoint"].Rows)-len(in.before.Tables["AuditCheckpoint"].Rows),
				"the checkpoint row committed")
			require.Equal(t, in.before.Tables["SystemMetadata"].Rows, in.after.Tables["SystemMetadata"].Rows,
				"the high-water mark was not advanced (known gap)")
		})
	}
}

func TestPartialCommit_AccountLifecycleOps(t *testing.T) {
	for _, c := range accountLifecycleOps {
		for _, kind := range []faultstorage.FaultKind{faultstorage.KindEffectThenError, faultstorage.KindError} {
			t.Run(c.op+"/"+kind.String(), func(t *testing.T) {
				in, outcome, why := driveFaultCase(t, c.op, c.method, 1, kind)
				require.Equal(t, driveObserved, outcome, "premise: the fault must fire: %s", why)
				sink := &driveSink{t: t}
				checkOraclesReporting(sink, in)
				require.Empty(t, sink.findings, "no oracle may flag %s under %v", c.op, kind)
			})
		}
	}
}

// ReissueOneTimePassword is two commits by design (MERGE-FIX-3482G, audit_split.go): commit 1
// restricts the account and ends its sessions, commit 2 issues the credential. A lost
// acknowledgement on commit 1 therefore leaves the account restricted and NO password
// issued, and the caller is told it failed, which the oracle (d) rightly reads as "neither
// side", so it is asserted here as the state it must be: restricted, nothing issued, no
// success, no "reissued" audit row. A rollback of commit 1 leaves the user untouched.
func TestPartialCommit_ReissueOneTimePasswordSplitCommit(t *testing.T) {
	for _, op := range []string{
		"REST POST /api/v1/users/{id}/reissue-one-time-password",
		"GRPC keyorix.v1.UserService.ReissueOneTimePassword",
	} {
		t.Run(op+"/lost-ack-on-commit-1", func(t *testing.T) {
			in, outcome, why := driveFaultCase(t, op, "WithTransaction", 1, faultstorage.KindEffectThenError)
			require.Equal(t, driveObserved, outcome, "premise: the fault must fire: %s", why)
			require.False(t, in.result.Success, "a reissue whose credential was never issued must not be answered as a success: %s", in.result.Detail)
			var u models.User
			require.NoError(t, in.world.db.Where("username = ?", lifecycleFuzzUser).First(&u).Error)
			require.Equal(t, core.AccountPasswordResetRequired, u.AccountState, "commit 1 (the narrowing) committed")
			require.Nil(t, u.OneTimePasswordExpiresAt, "commit 2 never ran: no one-time password was issued")
			require.False(t, snapshotHasAuditEvent(in.after, core.EventUserOneTimePasswordReissued), "no 'reissued' row without a credential")
			// The narrowing's audit row is owed (runOwedAuditMutation): it sits in the pending
			// table until settled, not in the chain.
			require.Greater(t, len(in.after.Tables["PendingAuditEvent"].Rows), len(in.before.Tables["PendingAuditEvent"].Rows),
				"the narrowing's owed audit row is queued")
		})
		t.Run(op+"/rollback-of-commit-1", func(t *testing.T) {
			in, outcome, why := driveFaultCase(t, op, "WithTransaction", 1, faultstorage.KindError)
			require.Equal(t, driveObserved, outcome, "premise: the fault must fire: %s", why)
			require.False(t, in.result.Success, "a rolled-back reissue is an error: %s", in.result.Detail)
			sink := &driveSink{t: t}
			checkOraclesReporting(sink, in)
			require.Empty(t, sink.findings, "no oracle may flag a rolled-back reissue")
		})
		t.Run(op+"/lost-ack-on-commit-2", func(t *testing.T) {
			in, outcome, why := driveFaultCase(t, op, "WithTransaction", 2, faultstorage.KindEffectThenError)
			require.Equal(t, driveObserved, outcome, "premise: the fault must fire: %s", why)
			require.True(t, in.result.Success, "a committed credential must be answered as a success: %s", in.result.Detail)
			var u models.User
			require.NoError(t, in.world.db.Where("username = ?", lifecycleFuzzUser).First(&u).Error)
			require.NotNil(t, u.OneTimePasswordExpiresAt, "commit 2 committed: the one-time password is issued")
			require.True(t, snapshotHasAuditEvent(in.after, core.EventUserOneTimePasswordReissued), "the 'reissued' row committed with the credential")
		})
	}
}

// RemoveSelfFromShare removes the share and queues its audit row in ONE transaction
// (withOwedAuditMutation, internal/core/sharing.go): the row is owed, settled by the
// backfill, not written into the chain by the request. A lost acknowledgement therefore
// leaves the share gone and the audit row pending, which oracle (d) reads as "neither
// side" only because it compares against a reference whose row is already settled. Asserted
// as the state it must be: share deleted, audit row queued (not lost), and a rollback of
// the transaction leaves the share in place with nothing queued.
func TestPartialCommit_SelfShareRemovalLostAckQueuesItsAuditRow(t *testing.T) {
	const op = "REST DELETE /api/v1/secrets/{id}/self-share"
	t.Run("lost-ack", func(t *testing.T) {
		in, outcome, why := driveFaultCase(t, op, "WithTransaction", 1, faultstorage.KindEffectThenError)
		require.Equal(t, driveObserved, outcome, "premise: the fault must fire: %s", why)
		require.Equal(t, -1, len(in.after.Tables["ShareRecord"].Rows)-len(in.before.Tables["ShareRecord"].Rows), "the share row was removed")
		require.Greater(t, len(in.after.Tables["PendingAuditEvent"].Rows), len(in.before.Tables["PendingAuditEvent"].Rows),
			"the removal's owed audit row is queued, not lost")
	})
	t.Run("rollback", func(t *testing.T) {
		in, outcome, why := driveFaultCase(t, op, "WithTransaction", 1, faultstorage.KindError)
		require.Equal(t, driveObserved, outcome, "premise: the fault must fire: %s", why)
		require.False(t, in.result.Success, "a rolled-back removal is an error: %s", in.result.Detail)
		require.Equal(t, len(in.before.Tables["ShareRecord"].Rows), len(in.after.Tables["ShareRecord"].Rows), "the share stays")
		require.Equal(t, len(in.before.Tables["PendingAuditEvent"].Rows), len(in.after.Tables["PendingAuditEvent"].Rows), "nothing is queued")
	})
}
