// legal_hold.go — deployment-wide legal hold (ISO 27001 A.5.34 / eDiscovery / DORA
// record-keeping). While a hold is active the background purge/retention jobs are
// blocked from hard-deleting records (the schedulers call IsLegalHoldActive each
// tick), so data subject to litigation or investigation is preserved. Placing and
// lifting a hold are audited; the row history is the evidence of when holds applied.
// Placing commits during an audit outage with its row owed; lifting fails closed.
package core

import (
	"context"
	"errors"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// Legal-hold audit event types.
const (
	EventLegalHoldPlaced = "data.legal_hold_placed"
	EventLegalHoldLifted = "data.legal_hold_lifted"
)

// GetActiveLegalHold returns the current active hold, or (nil, nil) when none.
func (c *KeyorixCore) GetActiveLegalHold(ctx context.Context) (*models.LegalHold, error) {
	return c.storage.GetActiveLegalHold(ctx)
}

// IsLegalHoldActive reports whether a legal hold is currently in effect. The purge
// schedulers call this each tick and skip when it returns true; on error they must
// fail SAFE (skip the purge), so a transient lookup failure never risks destroying
// data that may be under hold.
func (c *KeyorixCore) IsLegalHoldActive(ctx context.Context) (bool, error) {
	hold, err := c.storage.GetActiveLegalHold(ctx)
	if err != nil {
		return false, err
	}
	return hold != nil, nil
}

// legalHoldGuard returns a non-nil error when a deployment-wide legal hold is active OR
// its status cannot be confirmed — fail SAFE. The hard-delete purges call this at their
// top (inside the scheduler lock, immediately before the deletes) so a hold placed after
// the scheduler's pre-lock check still aborts the in-flight purge, never destroying
// records that may be under hold.
func (c *KeyorixCore) legalHoldGuard(ctx context.Context) error {
	held, err := c.IsLegalHoldActive(ctx)
	if err != nil {
		return fmt.Errorf("refusing to purge: could not confirm legal-hold status: %w", err)
	}
	if held {
		return fmt.Errorf("refusing to purge: %w", ErrLegalHoldActive)
	}
	return nil
}

// PlaceLegalHold activates a deployment-wide legal hold with a reason. Refuses if a
// hold is already active. actorID is the placing admin.
//
// The active check below and the insert in CreateLegalHold are not atomic: two
// concurrent calls can both observe "no active hold" before either commits (#305).
// That TOCTOU window fails SAFE, not open — a partial unique index on legal_holds
// (released) WHERE released = false means only one of the two inserts can succeed,
// and the loser's CreateLegalHold returns storage.ErrLegalHoldAlreadyActive, which
// is mapped to the same "already active" client error as the pre-check below rather
// than a 500.
//
// #377: placement used to be gated on only the plain system.write permission — the
// same tier LiftLegalHold used before #157 tightened it — letting any system.write
// holder place a bogus/decoy hold that halts all four purge/prune schedulers
// deployment-wide until someone lifts it (reversible griefing, not data loss, but
// still an under-authorized compliance control). Placement has no prior actor to
// compare against the way lift compares against the placer, so the direct mirror of
// #157's "placer-or-admin-tier" rule is: only an admin-tier (permission-bypass)
// principal may place a hold. A denied placement attempt is itself audited.
func (c *KeyorixCore) PlaceLegalHold(ctx context.Context, actorID uint, reason string) (*models.LegalHold, error) {
	if reason == "" {
		return nil, fmt.Errorf("%s: %s", i18n.T("ErrorValidation", nil), "a reason is required to place a legal hold")
	}
	adminRole, err := c.isGlobalAdminRoleName(ctx, actorID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	if adminRole == "" {
		c.writeAuditEventFailed(ctx, EventLegalHoldPlaced, actorPtr(actorID), nil, "",
			fmt.Sprintf("legal hold placement DENIED: actor %d is not an admin-tier principal", actorID))
		return nil, permissionDeniedf("%s: %s", i18n.T("ErrorPermissionDenied", nil),
			"only an admin-tier principal may place a legal hold")
	}
	if active, err := c.storage.GetActiveLegalHold(ctx); err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	} else if active != nil {
		return nil, fmt.Errorf("%s: %s", i18n.T("ErrorValidation", nil), "a legal hold is already active")
	}
	// AUDIT-OUTAGE-LEGALHOLD-1 (ask audit-outage-policy-1-legal-hold-place (a)): a
	// hold only stops purges, it gives nobody access, so placing it is never blocked
	// by the audit log: the hold commits with a pending record of its row, which is
	// appended right after or by BackfillPendingAuditEvents
	// (INV-CORE-revocation-audit-owed). The audit-log retention purge is the one purge
	// that commits when its own row is refused, and a hold is what stops it, so a hold
	// must be placeable during an audit outage. Lifting stays fail closed.
	//
	// The transaction takes legalHoldLockKey first, as PurgeAuditLogs does before it
	// reads the hold: a purge that has already checked commits before this hold can,
	// and one that has not yet checked waits for this commit and then sees the hold.
	var hold *models.LegalHold
	err = c.withOwedAuditMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		if err := lockNamedKeysInTxOn(ctx, tx, legalHoldLockKey); err != nil {
			return err
		}
		var cerr error
		hold, cerr = tx.CreateLegalHold(ctx, &models.LegalHold{
			Reason: reason, PlacedBy: actorID, PlacedAt: c.now(), Released: false,
		})
		if cerr != nil {
			return cerr
		}
		c.writeAuditEventFullOn(ctx, tgt, EventLegalHoldPlaced, actorPtr(actorID), nil, nil, "",
			fmt.Sprintf("legal hold %d placed: %s", hold.ID, reason))
		return nil
	})
	if errors.Is(err, storage.ErrLegalHoldAlreadyActive) {
		return nil, fmt.Errorf("%s: %s", i18n.T("ErrorValidation", nil), "a legal hold is already active")
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err)
	}
	return hold, nil
}

// legalHoldLockKey is the in-transaction named lock ordering a hold's placement
// against every hard-delete that checks the hold inside its own transaction
// (refuseUnderLegalHoldInTx). A placement takes it EXCLUSIVE, every deleter takes
// it SHARED: deleters never wait for each other, and on PostgreSQL a deleter's
// hold check cannot run between a placement's insert and its commit. On SQLite
// every write transaction is already serialized (BEGIN IMMEDIATE), and the lock
// is a no-op there.
const legalHoldLockKey = "legal-hold"

// auditRetentionPurgeLockKey serialises audit-log retention purges against each
// other. Taken EXCLUSIVE by PurgeAuditLogs after refuseUnderLegalHoldInTx and
// before it reads the retention anchor: the shared legal-hold lock lets two purges
// pass that check together, and both would then sign a purged count built on the
// same previous anchor (the second overwrites the first's).
const auditRetentionPurgeLockKey = "audit-retention-purge"

// lockNamedKeyInTxSharedOn takes key in shared mode with tx.LockNamedKeyInTxShared,
// with the wrapping lockNamedKeysInTxOn gives a failure. A single key has no order
// to check.
func lockNamedKeyInTxSharedOn(ctx context.Context, tx storage.Storage, key string) error {
	if err := tx.LockNamedKeyInTxShared(ctx, key); err != nil {
		return fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	return nil
}

// refuseUnderLegalHoldInTx is the authoritative hold check of a hard-delete that
// runs in tx: it takes legalHoldLockKey in SHARED mode, then reads the hold
// through tx, and refuses when a hold is active or its status cannot be confirmed
// (fail SAFE). Call it as the first statement of the transaction, before any
// delete. PlaceLegalHold takes the same lock EXCLUSIVE before its insert, so on
// PostgreSQL (READ COMMITTED) a placement either committed before the read below
// (which sees it) or waits until this transaction has committed: no hold can
// commit between this check and the deletes that follow it in tx. The shared mode
// is what lets the per-write version-limit trim call it without every secret write
// queueing behind another. Callers: PurgeAuditLogs, PurgeExpiredSoftDeletes,
// PurgeExpiredComplianceRecords, RemoveExpiredRoleGrants, RemoveExpiredShares,
// the version-limit trim and PurgeOldSecretVersions
// (INV-CORE-legal-hold-place-ordered-against-audit-purge).
func refuseUnderLegalHoldInTx(ctx context.Context, tx storage.Storage) error {
	if err := lockNamedKeyInTxSharedOn(ctx, tx, legalHoldLockKey); err != nil {
		return fmt.Errorf("refusing to purge: could not confirm legal-hold status: %w", err)
	}
	hold, err := tx.GetActiveLegalHold(ctx)
	if err != nil {
		return fmt.Errorf("refusing to purge: could not confirm legal-hold status: %w", err)
	}
	if hold != nil {
		return fmt.Errorf("refusing to purge: %w", ErrLegalHoldActive)
	}
	return nil
}

// LiftLegalHold releases the active hold so the purge jobs resume. Refuses if no
// hold is active. actorID is the lifting admin.
//
// #380: placement always records a Reason, but lift previously recorded none — the
// audit trail showed WHO/WHEN a hold was lifted but never WHY. reason is required,
// mirroring placement's own required-reason precedent, and is persisted on the row
// (ReleaseReason) and in the audit description.
//
// Separation of duties (#157): both place and lift are gated on the same
// system.write permission, so without an additional check whoever placed a hold
// specifically to preserve evidence could have it lifted by any other system.write
// holder — including, worst case, an insider under investigation lifting a hold a
// colleague placed over that insider's own conduct. Rather than a full dual-control
// workflow (which would need a new approval step this compliance control doesn't
// otherwise have), the practical restriction is: only the placer OR a principal who
// holds an admin-tier (permission-bypass) role may lift — mirroring the "different,
// higher-tier principal" framing without inventing a new permission tier, and
// without deadlocking release if the original placer is unavailable. A denied
// attempt is itself audited (distinctly from a successful lift) so the asymmetry
// between placer and lifter is visible either way.
func (c *KeyorixCore) LiftLegalHold(ctx context.Context, actorID uint, reason string) error {
	if reason == "" {
		return fmt.Errorf("%s: %s", i18n.T("ErrorValidation", nil), "a reason is required to lift a legal hold")
	}
	hold, err := c.storage.GetActiveLegalHold(ctx)
	if err != nil {
		return fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	if hold == nil {
		return fmt.Errorf("%s: %s", i18n.T("ErrorValidation", nil), "no legal hold is active")
	}
	if actorID != hold.PlacedBy {
		adminRole, err := c.isGlobalAdminRoleName(ctx, actorID)
		if err != nil {
			return fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
		}
		if adminRole == "" {
			c.writeAuditEventFailed(ctx, EventLegalHoldLifted, actorPtr(actorID), nil, "",
				fmt.Sprintf("legal hold %d lift DENIED: actor %d is neither the placer (%d) nor an admin-tier principal", hold.ID, actorID, hold.PlacedBy))
			return permissionDeniedf("%s: %s", i18n.T("ErrorPermissionDenied", nil),
				"only the placing admin or an admin-tier principal may lift this legal hold")
		}
	}
	now := c.now()
	// AUDIT-TX-3: lifting a hold lets the purge jobs destroy data again, so the
	// release and its audit row commit together (fail closed).
	//
	// #4210: the release is a conditional, column-scoped UPDATE on released=false,
	// not a Save of the struct read above. A lift that lost a race to another lift
	// matches no row and is refused with ErrLegalHoldAlreadyReleased (no second
	// audit row, the first lifter's attribution stays); nothing here can write
	// released=false back over a lift.
	if err := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		released, err := tx.ReleaseLegalHold(ctx, hold.ID, actorID, now, reason)
		if err != nil {
			return err
		}
		if !released {
			return storage.ErrLegalHoldAlreadyReleased
		}
		c.writeAuditEventFullOn(ctx, tgt, EventLegalHoldLifted, actorPtr(actorID), nil, nil, "",
			fmt.Sprintf("legal hold %d lifted by %d (originally placed by %d): %s", hold.ID, actorID, hold.PlacedBy, reason))
		return nil
	}); err != nil {
		if errors.Is(err, storage.ErrLegalHoldAlreadyReleased) {
			return fmt.Errorf("%s: %w", i18n.T("ErrorValidation", nil), err)
		}
		return fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err)
	}
	return nil
}
