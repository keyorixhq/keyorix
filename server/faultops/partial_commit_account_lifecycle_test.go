package faultops

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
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
