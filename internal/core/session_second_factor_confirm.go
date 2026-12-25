// session_second_factor_confirm.go — ADR-135 D2: a session minted without a
// second factor (an SSO login, an enrolment made after sign-in) confirms a
// Keyorix-held factor and the CALLING session is stamped SecondFactor=true, so a
// project that requires MFA lets it in. The factors are a TOTP code on
// /auth/mfa/stepup and a passkey on /auth/webauthn/reauth; a recovery code keeps
// its step-up grant but never stamps. The stamp and its
// auth.session_second_factor_confirmed row commit with the step-up grant in one
// audited transaction, so a refused row leaves neither. Trust in the identity
// provider's own MFA is not part of this (ADR-135 D2.8, deferred).
package core

import (
	"context"
	"errors"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// EventSessionSecondFactorConfirmed records that a session was stamped
// SecondFactor=true by a confirmed TOTP code or passkey. #nosec G101 -- audit event type, not a credential
const EventSessionSecondFactorConfirmed = "auth.session_second_factor_confirmed"

// ErrSessionCannotConfirmSecondFactor refuses a confirm from a session that may
// never carry the stamp: an impersonation session, a setup-only session, or a
// session id that is not the caller's. Pre-verdict: no code was evaluated.
var ErrSessionCannotConfirmSecondFactor = errors.New("this session cannot confirm a second factor: impersonation and setup-only sessions are never stamped")

// ErrNoSecondFactorEnrolled answers a TOTP confirm from an account with no TOTP
// enrolled (ADR-135 D2.6). Pre-verdict, like the other account-state refusals.
var ErrNoSecondFactorEnrolled = errors.New("no authenticator app is enrolled on this account; enrol a second factor on the Security tab of your profile, then confirm it for this session")

// ProjectMFARequiredMessage is the one refusal text of a project that requires
// MFA, for a session that has not confirmed a second factor. REST
// (ProjectMFARequired) and gRPC (PermissionDenied) both send it verbatim, so the
// two transports tell the user the same two ways out: confirm, or enrol first.
const ProjectMFARequiredMessage = "This project requires multi-factor authentication. Confirm your second factor for this session " +
	"(an authenticator code or a passkey: POST /api/v1/auth/mfa/stepup or passkey re-authentication), " +
	"or enrol one first on the Security tab of your profile if you have none."

// Second factor names recorded on auth.session_second_factor_confirmed.
const (
	sessionFactorTOTP    = "totp"
	sessionFactorPasskey = "passkey"
)

// checkSessionMayConfirm is the pre-verdict half of ADR-135 D2.5: refused in core,
// whatever the transport's own route gates say. sessionID nil (a PAT or machine
// principal, or a caller with no session) stamps nothing and is not refused here.
// It returns the session's stored token hash (the HTTP auth-cache key), which
// evictStampedSession clears once the stamp has committed.
func (c *KeyorixCore) checkSessionMayConfirm(ctx context.Context, userID uint, sessionID *uint) (string, error) {
	if sessionID == nil {
		return "", nil
	}
	s, err := c.storage.GetSessionByID(ctx, *sessionID)
	if err != nil {
		return "", classifyReadError(err, "session not found")
	}
	if s.UserID != userID || s.ImpersonatedBy != nil || s.SetupOnly {
		return "", ErrSessionCannotConfirmSecondFactor
	}
	return s.SessionToken, nil
}

// evictStampedSession drops the stamped session's HTTP auth-cache entry, so its
// next request re-reads SecondFactor instead of serving the cached false for up
// to the cache TTL. Delete-only (never a tombstone): the session stays valid. The
// gRPC transport has no cache and reads the session facts on every call.
func (c *KeyorixCore) evictStampedSession(tokenHash string) {
	c.clearCachedTokens(tokenHash)
}

// stampSessionOn stamps sessionID inside the step-up's audited transaction and
// writes its audit row there. A conditional update that matches nothing (the
// session was rotated, revoked or turned out not stampable since the pre-check)
// fails the transaction, so the grant is not issued either.
func (c *KeyorixCore) stampSessionOn(ctx context.Context, tx storage.Storage, tgt auditTarget, userID, sessionID uint, factor string) error {
	marked, err := tx.MarkSessionSecondFactor(ctx, sessionID, userID)
	if err != nil {
		return err
	}
	if !marked {
		return fmt.Errorf("session %d of user %d could not be stamped (rotated, revoked, impersonation or setup-only)", sessionID, userID)
	}
	uid := userID
	c.writeAuditEventFullOn(ctx, tgt, EventSessionSecondFactorConfirmed, &uid, nil, nil, "",
		fmt.Sprintf("user %d confirmed a second factor on session_id=%d (factor=%s)", userID, sessionID, factor))
	return nil
}
