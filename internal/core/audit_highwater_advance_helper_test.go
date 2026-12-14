package core

import (
	"context"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// advanceAuditHighWater drives the high-water compare-and-set on its own, outside
// the checkpoint transaction, for the tests that race two holders of the mark
// (audit_highwater_cas_test.go) or check the witness and seal handling. In
// production the mark is only written by commitAuditCheckpoint, in the same
// transaction as the checkpoint row (AUDIT-LOCK-TAILS-1). A failure leaves the
// mark unwritten, as a rolled-back commitAuditCheckpoint would.
func (c *KeyorixCore) advanceAuditHighWater(ctx context.Context, cp *models.AuditCheckpoint) {
	bind := c.sealBinding()
	sig, err := c.signCheckpointUnder(cp, bind)
	if err != nil {
		return
	}
	val := auditHighWaterValueSealed(cp, bind, sig)
	bumpTo, wrote, err := c.casAuditHighWaterOn(ctx, c.storage, cp, val)
	if err != nil {
		return
	}
	c.settleAuditHighWater(ctx, cp, bind, val, bumpTo, wrote)
	c.publishAuditAnchor(ctx, cp)
}
