package core

import (
	"context"
	"errors"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// errPurgeDeploymentBound stops a purge transaction whose process is not bound
// to the deployment id the database holds now: another replica's mint
// (BindAuditDeployment) committed after this process last adopted the id.
// PurgeAuditLogs rolls back and starts over; the next attempt's seal load
// adopts the id, so the anchor is signed bound.
var errPurgeDeploymentBound = errors.New("the audit trail was bound to a deployment id while the purge was starting")

// purgeAnchorBindingMoved is the compare-and-set of a purge's retention anchor
// against the bound state (AUDIT-PURGE-ANCHOR-CAS-1). It re-reads the
// audit_deployment_id row through tx and reports errPurgeDeploymentBound when
// the row names another id than the one this process signs under.
//
// The caller runs it after DeleteAuditLogsBefore, so the row is read under
// the lock a mint's marker append takes (PostgreSQL's audit-chain lock;
// SQLite's write lock, held from BEGIN IMMEDIATE): a mint either committed
// before this read and is seen, or commits after this purge and then finds
// the anchor moved and binds again over it (errAuditDeploymentAnchorMoved).
// Without the check an unbound replica overwrote the minting replica's v3
// anchor with an unbound one after the marker, and the trail read BROKEN
// until the next re-sign.
//
// A missing row never refuses: a bound process with no row is the offline
// verifier's finding, as in adoptAuditDeploymentID.
func (c *KeyorixCore) purgeAnchorBindingMoved(ctx context.Context, tx storage.Storage) error {
	if !c.AuditCheckpointsAvailable() {
		return nil // no anchor is signed
	}
	row, found, err := tx.GetSystemMetadata(ctx, auditDeploymentIDKey)
	if err != nil {
		return fmt.Errorf("failed to re-read the audit deployment id: %w", err)
	}
	c.auditSealMu.Lock()
	bound := c.auditDeploymentID
	c.auditSealMu.Unlock()
	if found && row != bound {
		return errPurgeDeploymentBound
	}
	return nil
}
