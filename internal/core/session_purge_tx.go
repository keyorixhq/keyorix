// session_purge_tx.go — PURGE-TX-NOV-1 (R1.16 class, after #4811). A second-factor
// change (TOTP activate/disable, the first passkey registered, the last one removed)
// and a SCIM deactivation or deprovision end the account's sessions and every MFA
// step-up grant in the SAME transaction as the change. These purges used to run
// after the commit and only log their failure, so a session or grant minted before
// the change survived a change reported as successful (and, for a deactivation, came
// back to life on reactivation). A failed purge now rolls the change back and the
// caller gets the retryable storage fault (503 + Retry-After): nothing changed,
// retry. INV-CORE-password-change-ends-other-sessions-in-tx lists every path.
package core

import (
	"context"
	"fmt"
	"slices"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// purgeSessionsAndStepUpGrantsInTx deletes userID's sessions except keepID (0 = all
// of them) and every MFA step-up grant, on tx. The session hashes are listed first,
// in a savepoint (a failed listing never fails the change; it is handled after the
// commit by finishSessionPurge). Either delete failing fails the transaction with a
// retryable storage fault, so the change rolls back with it.
func purgeSessionsAndStepUpGrantsInTx(ctx context.Context, tx storage.Storage, userID, keepID uint) (sessionEvictions, error) {
	ev := listSessionHashesInTx(ctx, tx, userID)
	if err := tx.DeleteSessionsForUserExcept(ctx, userID, keepID); err != nil {
		return ev, &storageReadFault{cause: fmt.Errorf("end the account's other sessions: %w", err)}
	}
	if err := tx.DeleteMFAStepUpGrantsFor(ctx, userID); err != nil {
		return ev, &storageReadFault{cause: fmt.Errorf("remove the account's step-up grants: %w", err)}
	}
	return ev, nil
}

// finishSessionPurge is purgeSessionsAndStepUpGrantsInTx's post-commit half: it evicts
// the deleted sessions from the HTTP auth cache (keepHash, the kept session, is never
// evicted) and audits a failed listing. It recovers its own panic: the change has
// committed.
func (c *KeyorixCore) finishSessionPurge(ctx context.Context, userID uint, ev sessionEvictions, keepHash, reason string) {
	if keepHash != "" {
		ev.Hashes = slices.DeleteFunc(ev.Hashes, func(h string) bool { return h == keepHash })
	}
	c.evictSessionsAndAudit(ctx, userID, ev, evictTombstone, reason)
}

// savepointRetryOnce runs fn in a savepoint of tx and, if it fails, once more. It is
// for a cleanup whose persistent failure must NOT roll back the enclosing change (a
// deactivation: a narrowing decision is never blocked); the caller reports the
// returned error after the commit.
func savepointRetryOnce(ctx context.Context, tx storage.Storage, fn func(sp storage.Storage) error) error {
	var err error
	for range 2 {
		if err = tx.WithTransaction(ctx, fn); err == nil {
			return nil
		}
	}
	return err
}
