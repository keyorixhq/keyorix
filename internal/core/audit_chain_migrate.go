// audit_chain_migrate.go — one-time re-encoding of the audit hash chain
// (ADR-029) after computeAuditEntryHash's length-prefixed-encoding fix, a
// breaking hash-format change (see local_audit_chain.go's doc comment for
// why the old NUL-delimited encoding was non-injective and had to change).
//
// This is deliberately an operator-triggered maintenance operation, not
// something that runs automatically at startup or on a schedule: rewriting
// every historical row of the one dataset whose entire purpose is tamper
// evidence is exactly the kind of change that should happen with an operator
// watching, during a maintenance window, not silently on the next deploy.
package core

import (
	"context"
	"errors"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// MigrateAuditChainEncoding re-derives entry_hash/prev_hash for every chained
// audit_events row under the current hash encoding. See
// storage.Storage.MigrateAuditChainEncoding's doc for the full contract,
// including why the caller MUST ensure no other process is concurrently
// writing to this database's audit_events table for the duration of a
// non-dry-run call (stop the server, or run during a maintenance window —
// this call's own transaction only protects against concurrent writes
// through this SAME storage backend's LogAuditEvent path).
//
// dryRun computes and returns the result WITHOUT persisting anything.
//
// On a real (non-dry-run) run: if a retention-anchored row was migrated, the
// anchor is re-signed and persisted under the row's newly computed
// entry_hash (its PrevHash is unchanged — it represents an already-purged
// predecessor that cannot be recomputed under any encoding). A new audit
// event recording the migration is then appended, chained under the new
// encoding — becoming the chain's fresh, self-consistent head. All three
// commit together or not at all (#4718).
func (c *KeyorixCore) MigrateAuditChainEncoding(ctx context.Context, actorID uint, dryRun bool) (*storage.AuditChainMigrationResult, error) {
	if dryRun {
		anchor, err := c.loadAuditRetentionAnchor(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to load audit chain re-anchor: %w", err)
		}
		result, err := c.storage.MigrateAuditChainEncoding(ctx, true, anchor)
		if err != nil {
			return nil, migrateAuditChainError(err)
		}
		// No audit event on a dry run (F5, audit-completeness campaign):
		// confirmed intentional, not a gap — the dry run persists nothing and
		// has no effect to record, and TestMigrateAuditChainEncoding_Core_
		// DryRunPersistsNothing already asserts zero "audit.chain_migrated"
		// events after a dry-run call. Only a real run appends one, below.
		return result, nil
	}

	// #4718: the re-encoding, the re-signed retention anchor and the
	// audit.chain_migrated row commit in ONE transaction (withAuditedMutation,
	// fail closed). The storage migration runs nested (a SAVEPOINT of this
	// transaction), so a refused row, or a failed anchor re-sign, leaves every row
	// under its old encoding and the anchor untouched; re-running is safe. The row
	// is the last statement, chained under the new encoding as the fresh head.
	var result *storage.AuditChainMigrationResult
	if err := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		// Read through tx: a purge committing between an outside read and the
		// migration would make the pre-flight refuse an intact chain.
		anchor, aerr := c.loadAuditRetentionAnchorFrom(ctx, tx)
		if aerr != nil {
			return fmt.Errorf("failed to load audit chain re-anchor: %w", aerr)
		}
		var merr error
		result, merr = tx.MigrateAuditChainEncoding(ctx, false, anchor)
		if merr != nil {
			return migrateAuditChainError(merr)
		}
		if result.AnchorRowID != 0 {
			if err := c.persistAuditRetentionAnchor(ctx, tx, result.AnchorRowID, anchor.PrevHash, result.AnchorNewEntryHash, anchor.PurgedEvents, anchor.PurgedBreak, anchor.PublicationSince); err != nil {
				return fmt.Errorf("re-signing the audit chain retention anchor failed, so nothing was migrated (re-running is safe): %w", err)
			}
		}
		c.writeAuditEventFullOn(ctx, tgt, "audit.chain_migrated", &actorID, nil, nil, "",
			fmt.Sprintf("audit hash-chain re-encoded: %d rows migrated, %d unchained legacy rows skipped, new head id %d",
				result.RowsMigrated, result.UnchainedRowsSkipped, result.HeadID))
		return nil
	}); err != nil {
		return nil, err
	}
	return result, nil
}

// migrateAuditChainError classifies a storage migration failure. A pre-flight
// refusal (gap, broken link, changed row) is a precondition failure the operator
// must read, with its own text: transports classify it by
// storage.ErrAuditChainReencodeRefused (HTTP: 409), so it is not wrapped in the
// generic failure prefix.
func migrateAuditChainError(err error) error {
	if errors.Is(err, storage.ErrAuditChainReencodeRefused) {
		return err
	}
	return fmt.Errorf("failed to migrate audit chain encoding: %w", err)
}
