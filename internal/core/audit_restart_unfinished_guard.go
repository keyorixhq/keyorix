package core

import (
	"context"
	"fmt"
)

// refuseWhileAuditRestartUnfinished is the entry check of every operation that
// removes audit rows or changes the checkpoint key (ADR-134 §10.1 rule 6,
// §10.2 rows 19-20): while the newest seal record is a restart whose steps 2-4
// are not all done (§4.4 S2), op is refused with ErrAuditRestartUnfinished,
// naming the --resume-seal digest. A purge would remove rows the restart's
// plan certified, and a key change would leave the record signed under a key
// the resume can no longer derive; the operator completes the restart first.
//
// restart-chain --confirm and --resume-seal run offline under the exclusive
// database lock, so no restart starts or finishes between this check and the
// caller's write. Without a checkpoint key no restart record can be
// authenticated, and a seal list that does not authenticate is not resumable
// (AuditSegmentRestartUnfinished); the chain already reads BROKEN in both
// cases and the check passes. internal/core/guards
// (audit_restart_unfinished_guard_test.go) fails when a new purge or key-change
// path skips this call.
func (c *KeyorixCore) refuseWhileAuditRestartUnfinished(ctx context.Context, op string) error {
	if !c.AuditCheckpointsAvailable() {
		return nil
	}
	set, err := c.loadAuditSeals(ctx)
	if err != nil {
		return fmt.Errorf("%s: check for an unfinished segment restart: %w", op, err)
	}
	if set.problem != "" {
		return nil
	}
	problem, err := c.auditRestartUnfinishedProblem(ctx, set)
	if err != nil {
		return fmt.Errorf("%s: check for an unfinished segment restart: %w", op, err)
	}
	if problem == "" {
		return nil
	}
	return fmt.Errorf("%w: %s refused: %s first", ErrAuditRestartUnfinished, op, problem)
}
