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
	"log"

	"github.com/keyorixhq/keyorix/internal/besteffort"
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

// EventUndeliveredSessionStampCleared records that a confirm was refused after
// its write had landed (a lost commit acknowledgement, a panic after the commit)
// and the stamp it set was cleared, so the refused confirm leaves the session as
// it was. #nosec G101 -- audit event type, not a credential
const EventUndeliveredSessionStampCleared = "auth.undelivered_session_second_factor_cleared"

// EventUndeliveredSessionStampUnresolved records that, after a refused confirm,
// it could not be established that the session does not carry a stamp the
// confirm set. Loud on purpose, like EventUndeliveredStepUpGrantUnresolved. #nosec G101 -- audit event type, not a credential
const EventUndeliveredSessionStampUnresolved = "auth.undelivered_session_second_factor_unresolved"

// sessionStamp is the calling session as checkSessionMayConfirm read it before
// the confirm: its stored token hash (the HTTP auth-cache key, which
// evictStampedSession clears once a stamp has committed or been undone), and
// whether it was already stamped (an earlier confirm, or a login that verified a
// second factor). A refused confirm undoes only a stamp it can have set itself
// (clearUndeliveredStamp), so stampedBefore keeps an earlier stamp out of reach.
type sessionStamp struct {
	sessionID     uint
	tokenHash     string
	stampedBefore bool
}

// checkSessionMayConfirm is the pre-verdict half of ADR-135 D2.5: refused in core,
// whatever the transport's own route gates say. sessionID nil (a PAT or machine
// principal, or a caller with no session) stamps nothing, is not refused here,
// and returns a nil sessionStamp.
func (c *KeyorixCore) checkSessionMayConfirm(ctx context.Context, userID uint, sessionID *uint) (*sessionStamp, error) {
	if sessionID == nil {
		return nil, nil
	}
	s, err := c.storage.GetSessionByID(ctx, *sessionID)
	if err != nil {
		return nil, classifyReadError(err, "session not found")
	}
	if s.UserID != userID || s.ImpersonatedBy != nil || s.SetupOnly {
		return nil, ErrSessionCannotConfirmSecondFactor
	}
	return &sessionStamp{sessionID: s.ID, tokenHash: s.SessionToken, stampedBefore: s.SecondFactor}, nil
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

// clearUndeliveredStamp undoes the stamp of a confirm that is being refused
// after its stamping write failed or panicked: the write may still have landed
// (a lost commit acknowledgement, a panic after the commit), and a refused
// confirm must leave the session as it was. stamp nil (nothing was to be
// stamped) or stampedBefore (the session carried the stamp before this attempt,
// so nothing of this attempt can be undone without taking an earlier stamp
// with it) is a no-op. Otherwise a session found stamped now is cleared with a
// conditional update; the clear is a narrowing, so its row is owed
// (withOwedAuditMutation's split, runOwedAuditMutation) and the trail of a
// refused confirm never ends with auth.session_second_factor_confirmed. The
// auth cache is evicted after the clear commits and before the row settles, so
// no cached stamp outlives it. Runs on undoContext, so a client that went
// away after the commit does not stop it. Best-effort and panic-safe: the confirm is
// already being refused. A read or clear that fails or panics is logged and
// audited as EventUndeliveredSessionStampUnresolved.
//
// A concurrent confirm on the same session that commits between this
// attempt's pre-read and this undo is indistinguishable from this attempt's own
// landed stamp, and is cleared too: fail-closed (that session confirms again),
// and the trail ends with this undo's row, matching the state.
func (c *KeyorixCore) clearUndeliveredStamp(ctx context.Context, userID uint, stamp *sessionStamp, factor string) {
	if stamp == nil || stamp.stampedBefore {
		return
	}
	ctx, cancel := undoContext(ctx)
	defer cancel()
	uid, sid := userID, stamp.sessionID
	unresolved := func(what string, err error) error {
		log.Printf("SECURITY: a refused second-factor confirm (factor=%s) of user %d on session_id=%d %s: %v", factor, userID, sid, what, err)
		c.writeAuditEventFailed(ctx, EventUndeliveredSessionStampUnresolved, &uid, nil, "",
			fmt.Sprintf("a refused second-factor confirm (factor=%s) of user %d on session_id=%d %s; the session may carry a stamp the confirm was refused", factor, userID, sid, what))
		return err
	}
	besteffort.Run(ctx, "core.clearUndeliveredStamp", func() (rerr error) {
		defer func() {
			if r := recover(); r != nil {
				rerr = unresolved("could not be undone (the undo panicked)", fmt.Errorf("panic: %s", panicText(r)))
			}
		}()
		s, err := c.storage.GetSessionByID(ctx, sid)
		if err != nil {
			if isPositiveNotFound(err) {
				return nil // gone: nothing is left to carry a stamp
			}
			return unresolved("could not be checked for a landed stamp", err)
		}
		if !s.SecondFactor {
			return nil
		}
		settle, err := c.runOwedAuditMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
			cleared, err := tx.ClearSessionSecondFactor(ctx, sid, uid)
			if err != nil || !cleared {
				return err
			}
			c.writeAuditEventFullOn(ctx, tgt, EventUndeliveredSessionStampCleared, &uid, nil, nil, "",
				fmt.Sprintf("a second-factor confirm (factor=%s) of user %d on session_id=%d was refused after its stamp landed; the stamp was cleared", factor, userID, sid))
			return nil
		})
		if err != nil {
			return unresolved("landed its stamp, and clearing it failed", err)
		}
		c.evictStampedSession(stamp.tokenHash)
		settle()
		if s.RotatedAt != nil {
			// A refresh rotated the session in the window and its successor copied
			// the stamp: this undo cleared the stamped row only.
			return unresolved("landed its stamp on a session rotated since, whose successor may carry it", errors.New("session rotated after the stamp landed"))
		}
		return nil
	})
}
