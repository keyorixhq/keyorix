package core

import (
	"context"
	"fmt"
	"log"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// EventAuditCheckpointWritten: an operator wrote a signed audit checkpoint on demand
// (POST /api/v1/audit/checkpoint, gRPC AuditService.WriteAuditCheckpoint). The
// checkpoint row proves the chain head; this row records WHO asked for it. The
// background scheduler's checkpoints have no requester and write no such row.
const EventAuditCheckpointWritten = "audit.checkpoint_written"

// LogAuditCheckpointWritten records the requester of an on-demand checkpoint that
// WriteAuditCheckpointIncremental has already committed. It is written after the
// checkpoint, not in its transaction: the checkpoint is the tamper-evidence record
// itself and is not undone because its attribution row was refused. A refused row is
// logged and reported as false; the transports still answer with the checkpoint.
func (c *KeyorixCore) LogAuditCheckpointWritten(ctx context.Context, actorID uint, ip string, cp *models.AuditCheckpoint) bool {
	ok := c.writeAuditEventFull(ctx, EventAuditCheckpointWritten, actorPtr(actorID), nil, nil, ip,
		auditCheckpointWrittenDescription(cp))
	if !ok {
		log.Printf("audit: checkpoint %d was written but its %s row was not recorded", cp.ID, EventAuditCheckpointWritten)
	}
	return ok
}

func auditCheckpointWrittenDescription(cp *models.AuditCheckpoint) string {
	return fmt.Sprintf("signed audit checkpoint %d written on demand over %d chained events (head %d, key %s)",
		cp.ID, cp.ChainedEvents, cp.HeadID, cp.KeyVersion)
}
