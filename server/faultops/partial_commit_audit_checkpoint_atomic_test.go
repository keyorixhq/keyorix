package faultops

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// A CreateAuditCheckpoint whose commit succeeds but whose acknowledgement is lost
// (writeAuditCheckpointLocked, internal/core/audit_checkpoint.go) runs inside the
// transaction that also writes the anti-rollback high-water mark
// (INV-CORE-audit-checkpoint-row-and-mark-one-transaction), so the failure rolls back
// the row and the mark together: the call fails and neither is left behind. The
// failure this replaces was a committed checkpoint with no mark, which the chain
// verification read as tampering until the next checkpoint (FuzzIOFaultOperations R1,
// oracle (d) of FuzzStorageFaultOperations).
func TestPartialCommit_AuditCheckpointLostAckRollsBackRowAndMark(t *testing.T) {
	for _, op := range auditCheckpointOps {
		t.Run(op, func(t *testing.T) {
			in, outcome, why := driveFaultCase(t, op, "CreateAuditCheckpoint", 1, faultstorage.KindEffectThenError)
			require.Equal(t, driveObserved, outcome, "premise: the fault must fire: %s", why)
			require.False(t, in.result.Success, "the checkpoint write failed: %s", in.result.Detail)
			require.Equal(t, in.before.Tables["AuditCheckpoint"].Rows, in.after.Tables["AuditCheckpoint"].Rows,
				"the checkpoint row rolled back with the mark")
			require.Equal(t, in.before.Tables["SystemMetadata"].Rows, in.after.Tables["SystemMetadata"].Rows,
				"no high-water mark was left without its checkpoint")
			sink := &driveSink{t: t}
			checkOraclesReporting(sink, in)
			require.Empty(t, sink.findings, "no oracle may flag a rolled-back checkpoint")
		})
	}
}
