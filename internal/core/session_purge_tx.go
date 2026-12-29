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
// commit by finishSessionPurge). Either delete failing fails the transaction, so the
// change rolls back with it; the caller decides how the failure is answered
// (retryablePurgeFault for the factor changes, the SCIM write mapping for SCIM).
func purgeSessionsAndStepUpGrantsInTx(ctx context.Context, tx storage.Storage, userID, keepID uint) (sessionEvictions, error) {
	ev := listSessionHashesInTx(ctx, tx, userID)
	if err := tx.DeleteSessionsForUserExcept(ctx, userID, keepID); err != nil {
		return ev, fmt.Errorf("end the account's other sessions: %w", err)
	}
	if err := tx.DeleteMFAStepUpGrantsFor(ctx, userID); err != nil {
		return ev, fmt.Errorf("remove the account's step-up grants: %w", err)
	}
	return ev, nil
}

// endSessionAndStepUpGrantsInTx deletes the session sessionID and every MFA step-up
// grant of userID (restricted-secret-read and reauth), on tx: a logout and an own
// session revoke (ADR-135 D3). A grant is held per user, not per session, so it is
// ended even when the user has other live sessions; they confirm the factor again
// before their next restricted read. Either delete failing fails the transaction,
// so nothing is deleted and the caller answers its storage failure (the user
// retries); there is no half state where the session is gone but a grant is live.
func endSessionAndStepUpGrantsInTx(ctx context.Context, tx storage.Storage, userID, sessionID uint) error {
	if err := tx.DeleteSession(ctx, sessionID); err != nil {
		return err
	}
	if err := tx.DeleteMFAStepUpGrantsFor(ctx, userID); err != nil {
		return fmt.Errorf("end the account's step-up grants: %w", err)
	}
	return nil
}

// endAllSessionsAndStepUpGrantsInTx deletes every session of userID (owned or
// started as an impersonator) and every MFA step-up grant of userID, on tx: the
// admin force-logout (RevokeUserSessions). The sessions go first, so a step-up
// grant transaction holding a session FOR SHARE (LockLiveSession) makes this wait
// and the grant delete then sees that grant. Either delete failing fails the
// transaction: nothing is revoked and the caller reports the failure.
func endAllSessionsAndStepUpGrantsInTx(ctx context.Context, tx storage.Storage, userID uint) error {
	if err := tx.DeleteSessionsForUserExcept(ctx, userID, 0); err != nil {
		return err
	}
	if err := tx.DeleteMFAStepUpGrantsFor(ctx, userID); err != nil {
		return fmt.Errorf("end the account's step-up grants: %w", err)
	}
	return nil
}

// retryablePurgeFault answers a failed in-transaction purge of a factor change as the
// retryable storage fault (503 + Retry-After on the MFA and WebAuthn routes, which
// would otherwise answer a misleading 400): nothing changed, retry. nil stays nil.
func retryablePurgeFault(err error) error {
	if err == nil {
		return nil
	}
	return &storageReadFault{cause: err}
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
// deactivation. A re-enable widens access, so it fails closed: any of the three
// failing fails the transaction and the account stays blocked (answered as that
// path's storage write failure).
func sweepCredentialsOnReactivateInTx(ctx context.Context, tx storage.Storage, userID uint) (reactivationSweep, error) {
	sw := reactivationSweep{sessions: listSessionHashesInTx(ctx, tx, userID)}
	if err := tx.DeleteSessionsForUserExcept(ctx, userID, 0); err != nil {
		return sw, fmt.Errorf("end the sessions left from before the deactivation: %w", err)
	}
	pats, err := tx.RevokeAllPersonalAccessTokensForUser(ctx, userID)
	if err != nil {
		return sw, fmt.Errorf("revoke the personal access tokens left from before the deactivation: %w", err)
	}
	sw.patHashes = pats
	if err := tx.DeleteMFAStepUpGrantsFor(ctx, userID); err != nil {
		return sw, fmt.Errorf("remove the step-up grants left from before the deactivation: %w", err)
	}
	return sw, nil
}

// finishReactivationSweep evicts what sweepCredentialsOnReactivateInTx revoked from
// the auth cache, after the commit (tombstones: the credentials are gone).
func (c *KeyorixCore) finishReactivationSweep(ctx context.Context, userID uint, sw reactivationSweep, reason string) {
	c.evictSessionsAndAudit(ctx, userID, sw.sessions, evictTombstone, reason)
	c.invalidateTokenCache(sw.patHashes...)
}
