package faultops

import "testing"

// TestAuditCheckpointAnomalyOpsFaultSweep drives the ops of
// ops_audit_checkpoint_anomaly_test.go through every injected storage fault: no
// partial commit may be left behind (checkpoint without its state row, anomaly
// acknowledged without its audit row).
func TestAuditCheckpointAnomalyOpsFaultSweep(t *testing.T) {
	sweepOpsNoPartialCommit(t, restWriteAuditCheckpointKey, grpcWriteAuditCheckpointKey, restAckAnomalyKey)
}
