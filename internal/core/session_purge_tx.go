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

// reactivationSweep is what sweepCredentialsOnReactivateInTx removed, for the
// post-commit auth-cache eviction.
type reactivationSweep struct {
	sessions  sessionEvictions
	patHashes []string
}

// sweepCredentialsOnReactivateInTx revokes every session, PAT and MFA step-up grant
// userID still holds, on tx, for a transaction that re-enables the account (Andrei
// 2026-11-28, ask purge-tx-deactivation-leftover-on-reactivate). A deactivation never
// blocks on its own credential cleanup, so a persistent failure there commits with a
// row left behind, inert only while the account stays blocked; nothing can be minted
// for a blocked account, so whatever it holds when it is re-enabled predates the
// deactivation. A re-enable widens access, so it fails closed: either delete failing
// fails the transaction with the retryable storage fault and the account stays
// blocked.
func sweepCredentialsOnReactivateInTx(ctx context.Context, tx storage.Storage, userID uint) (reactivationSweep, error) {
	sw := reactivationSweep{sessions: listSessionHashesInTx(ctx, tx, userID)}
	if err := tx.DeleteSessionsForUserExcept(ctx, userID, 0); err != nil {
		return sw, &storageReadFault{cause: fmt.Errorf("end the sessions left from before the deactivation: %w", err)}
	}
	pats, err := tx.RevokeAllPersonalAccessTokensForUser(ctx, userID)
	if err != nil {
		return sw, &storageReadFault{cause: fmt.Errorf("revoke the personal access tokens left from before the deactivation: %w", err)}
	}
	sw.patHashes = pats
	if err := tx.DeleteMFAStepUpGrantsFor(ctx, userID); err != nil {
		return sw, &storageReadFault{cause: fmt.Errorf("remove the step-up grants left from before the deactivation: %w", err)}
	}
	return sw, nil
}

// finishReactivationSweep evicts what sweepCredentialsOnReactivateInTx revoked from
// the auth cache, after the commit (tombstones: the credentials are gone).
func (c *KeyorixCore) finishReactivationSweep(ctx context.Context, userID uint, sw reactivationSweep, reason string) {
	c.evictSessionsAndAudit(ctx, userID, sw.sessions, evictTombstone, reason)
	c.invalidateTokenCache(sw.patHashes...)
}
