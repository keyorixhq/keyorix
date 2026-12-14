package faultops

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// A CreateAuditCheckpoint whose commit succeeds but whose acknowledgement is lost
// (writeAuditCheckpointLocked, internal/core/audit_checkpoint.go) reads the row back: it is
// the write it just signed, so the checkpoint is answered as a success and the anti-rollback
// high-water mark (SystemMetadata) is advanced with it. Before, the error return skipped
// advanceAuditHighWater, leaving a committed checkpoint with no mark, which the chain
// verification read as tampering until the next checkpoint (FuzzIOFaultOperations R1,
// oracle (d) of FuzzStorageFaultOperations).
func TestPartialCommit_AuditCheckpointLostAckAdvancesHighWater(t *testing.T) {
	for _, op := range auditCheckpointOps {
		t.Run(op, func(t *testing.T) {
			in, outcome, why := driveFaultCase(t, op, "CreateAuditCheckpoint", 1, faultstorage.KindEffectThenError)
			require.Equal(t, driveObserved, outcome, "premise: the fault must fire: %s", why)
			require.True(t, in.result.Success, "a committed checkpoint is answered as a success: %s", in.result.Detail)
			require.Equal(t, 1, len(in.after.Tables["AuditCheckpoint"].Rows)-len(in.before.Tables["AuditCheckpoint"].Rows),
				"the checkpoint row committed")
			require.NotEqual(t, in.before.Tables["SystemMetadata"].Rows, in.after.Tables["SystemMetadata"].Rows,
				"the high-water mark advanced with the checkpoint")
			sink := &driveSink{t: t}
			checkOraclesReporting(sink, in)
			require.Empty(t, sink.findings, "no oracle may flag a lost-ack checkpoint")
		})
	}
}
