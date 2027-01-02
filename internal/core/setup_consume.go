// setup_consume.go — public consumption of credential-delivery setup tokens (ADR-028).
//
// These power the unauthenticated landing page a new principal reaches via their
// setup link: a GET that describes the token (no secrets) so the page can render the
// right form, and the consume that sets the password and lands the user logged in.
//
// The password-setting purposes (account_setup, password_reset_link) act on an
// existing account; invitation_accept lazily creates the invited account and
// materializes its project membership (ADR-024). Each is dispatched by purpose.
package core

import (
	"context"
	"errors"
	"fmt"
	"log"
	"runtime/debug"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/kdfmeter"

	"github.com/keyorixhq/keyorix/internal/besteffort"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// ErrInvalidSetupPassword wraps a password-policy rejection during setup-token
// consume. It is the ONLY consume failure whose reason is safe (and useful) to
// surface to the unauthenticated caller — the link stays live so they can retry.
// Every other failure (dead token, missing/duplicate account, internal error) is
// reported generically by the HTTP layer so the public endpoint is not an
// account-existence / error-string oracle.
var ErrInvalidSetupPassword = errors.New("invalid password")

// ErrSetupPostVerdict marks a setup consume that failed AFTER the token was
// found valid: a storage fault (or a recovered panic) in the account read, the
// identity read or the transaction (AUTH-2 item 1). The transaction is all or
// nothing, so nothing was written and the link still works. Server-side only:
// the transport answers it exactly like a dead token (the response must not say
// the token was valid) and audits setup_token.consume_error for an operator.
var ErrSetupPostVerdict = errors.New("setup consume failed after the token was validated")

// ErrSetupAppliedSessionUndelivered is wrapped with ErrSetupPostVerdict when the
// password-setup grant committed although its transaction reported an error, and
// the request was gone by the time that was read back: the link is spent and the
// new password is set, but the session it minted was never delivered and was
// deleted (sessionWriteOutcome). Nobody is left to receive the answer; the error
// exists so the server-side record says "applied", never "not applied".
var ErrSetupAppliedSessionUndelivered = errors.New("setup consume applied the new password, but its session was not delivered and was deleted")

// ErrSetupOutcomeUnknown is wrapped with ErrSetupPostVerdict when the
// password-setup grant transaction reported an error and the read-back that
// would tell whether it committed failed too: the new password may or may not
// be set and the link may or may not be spent. The session (or MFA challenge)
// is never delivered; auth.undelivered_session_unresolved records the doubt.
var ErrSetupOutcomeUnknown = errors.New("setup consume failed, and whether the new password was applied is unknown")

// setupRefusal marks a setup-link refusal with its reason for LogSetupConsumeFailure, which
// names the reason in fixed words from the errSetupRefused* sentinel (errors.Is) and never
// repeats the error text (INV-CORE-audit-description-no-external-error-text). The error's
// text is unchanged: the transport answers every refusal with the same dead-link message.
type setupRefusal struct {
	reason error // an errSetupRefused* sentinel
	err    error
}

func (e *setupRefusal) Error() string   { return e.err.Error() }
func (e *setupRefusal) Unwrap() []error { return []error{e.reason, e.err} }

func refuseSetup(reason, err error) error { return &setupRefusal{reason: reason, err: err} }

// The refusal reasons LogSetupConsumeFailure tells apart. A refusal without one is audited
// with a fixed generic reason.
var (
	errSetupRefusedUnknownLink  = errors.New("unknown setup link")
	errSetupRefusedExpiredLink  = errors.New("expired setup link")
	errSetupRefusedInactiveLink = errors.New("setup link no longer active")
	errSetupRefusedUsedLink     = errors.New("setup link already used")
	errSetupRefusedWrongFlow    = errors.New("setup link not valid for this flow")
	errSetupRefusedAccount      = errors.New("account missing or blocked")
	errSetupRefusedExternal     = errors.New("account managed by an external identity provider")
	errSetupRefusedInvitation   = errors.New("invitation cannot be accepted")
	errSetupRefusedInternal     = errors.New("internal error")
)

// SetupTokenInfo is the non-sensitive description of a setup token returned to the
// landing page. It deliberately carries no token, no hash, and no secret material.
type SetupTokenInfo struct {
	Purpose     string `json:"purpose"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name,omitempty"`
}

// SetupConsumeResult is returned after a setup token is consumed: the freshly minted
// session (auto-login) plus the user it belongs to, so the HTTP layer can build a
// login-shaped response.
type SetupConsumeResult struct {
	Session *models.Session
	User    *models.User
	// Identity is the response identity, resolved BEFORE anything was written
	// (AUTH-2 item 1): the transport builds the login response from it without
	// a storage read, so nothing fallible runs after the session is delivered.
	// Set with Session.
	Identity UserIdentity
	// MFAChallenge is set, with ErrMFARequired, for an account with a second
	// factor: the challenge was created in the same transaction that consumed
	// the token and set the password, so a failure leaves the link live.
	MFAChallenge string
}

// DescribeSetupToken validates a raw setup token (without consuming it) and returns
// a non-sensitive description for the landing page, or an error if the token is
// unknown, expired, or otherwise not active. It is the POST /auth/setup/describe path
// (the token travels in the request body, not the URL).
func (c *KeyorixCore) DescribeSetupToken(ctx context.Context, raw string) (*SetupTokenInfo, error) {
	tok, err := c.inspectActiveSetupToken(ctx, raw)
	if err != nil {
		return nil, err
	}
	info := &SetupTokenInfo{Purpose: tok.Purpose, Email: tok.SubjectEmail}
	// Resolve a friendly name when the account already exists (best-effort; never
	// leaks more than the display name the user set).
	if tok.SubjectUserID != nil {
		if u, uerr := c.storage.GetUser(ctx, *tok.SubjectUserID); uerr == nil {
			info.DisplayName = u.DisplayName
		}
	}
	return info, nil
}

// CompleteSetup consumes a setup token and materializes its effect. For the
// account_setup and password_reset_link purposes it: validates the new password
// BEFORE spending the token (a weak password must not burn the link), atomically
// consumes the token, sets the password (clearing the account back to active), and
// mints a login session so the user lands authenticated. The invitation_accept
// purpose is completed by the invitation producer, not here.
func (c *KeyorixCore) CompleteSetup(ctx context.Context, raw, newPassword, userAgent, ip string) (*SetupConsumeResult, error) {
	return c.CompleteSetupHoldingLoginSlot(ctx, raw, newPassword, userAgent, ip, nil)
}

// CompleteSetupHoldingLoginSlot is CompleteSetup for a transport that reserved
// a per-IP login-budget slot: when the account has a second factor, the slot is
// bound to the MFA challenge (as CreateMFAChallengeHoldingLoginSlot does), so
// the second factor hands it back when it delivers the session.
func (c *KeyorixCore) CompleteSetupHoldingLoginSlot(ctx context.Context, raw, newPassword, userAgent, ip string, slotID *uint) (*SetupConsumeResult, error) {
	tok, err := c.inspectActiveSetupToken(ctx, raw)
	if err != nil {
		return nil, err
	}
	return c.completeValidSetupToken(ctx, tok, newPassword, userAgent, ip, slotID)
}

// completeValidSetupToken is everything CompleteSetup does once the token is
// known to be valid. A PANIC anywhere in it comes back as an error (#3277
// follow-up), which the HTTP layer answers with its generic "could not be
// completed" 400, exactly as it answers this path's errors. A dead or forged
// token never gets here, so the Recovery 500 a panic used to reach told the
// caller the token was valid.
//
// Commit-aware the same way the error kinds are: a session written before the
// panic rolls back with the transaction it is inserted in (the password
// consume's, or mintAuditedLoginSession's with the invitation accept's
// invitation.accept_signed_in row) and its token is never returned. Nothing that runs after the session is minted can panic
// out (the session eviction and the audit writes recover their own),
// so a recovered panic never follows a minted session. Whatever else committed
// before the panic (the consumed token, the new password) is what the same
// write's error leaves too.
func (c *KeyorixCore) completeValidSetupToken(ctx context.Context, tok *models.SetupToken, newPassword, userAgent, ip string, slotID *uint) (result *SetupConsumeResult, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("SECURITY: setup token %d completion panicked after the token was validated; "+
				"refusing it like its error: %v\n%s", tok.ID, panicText(r), debug.Stack())
			result, err = nil, refuseSetup(errSetupRefusedInternal, fmt.Errorf("%s: setup completion panicked: %v", i18n.T("ErrorStorageFailed", nil), panicText(r)))
		}
	}()
	switch tok.Purpose {
	case SetupPurposeAccountSetup, SetupPurposePasswordResetLink:
		return c.completePasswordSetup(ctx, tok, newPassword, userAgent, ip, slotID)
	case SetupPurposeInvitationAccept:
		return c.completeInvitationAccept(ctx, tok, newPassword, userAgent, ip)
	default:
		return nil, refuseSetup(errSetupRefusedWrongFlow, fmt.Errorf("%s: setup token purpose %q is not completed at this endpoint", i18n.T("ErrorValidation", nil), tok.Purpose))
	}
}

// completePasswordSetup handles account_setup / password_reset_link: set the existing
// subject's password and auto-log them in (or, with a second factor enrolled,
// start the MFA challenge).
//
// The consume narrows access (every PAT and session of the account ends, R1.16) and
// widens it (the link is spent, a new password is set, a session or MFA challenge is
// created), so it is a mixed request applied as two commits, narrowing first
// (INV-CORE-mixed-request-split; #4718, ask 4718-setup-consume-split (a)):
//
//  1. Every PAT revoked and every session deleted, through runOwedAuditMutation with an
//     owed user.credentials_revoked row: an audit outage never keeps a stolen session
//     or PAT alive (INV-CORE-revocation-audit-owed). After the delete it re-reads the
//     token in its transaction and rolls back for a link that is no longer active, so a
//     losing concurrent consume does not end the session the winner just created.
//  2. The token consumed, the password hash and account state set, and the new session
//     (or the MFA challenge) inserted, with setup_token.consumed and
//     account.setup_completed as the transaction's last statements (withAuditedMutation,
//     INV-CORE-security-mutation-audit-same-tx): a refused row rolls all of it back. It
//     revokes the PATs and deletes the sessions again, in the same transaction as the new
//     password: a login with the old password between the two commits must not leave a
//     session the reset did not end.
//
// Everything fallible that is not a write runs before commit 1: the account read, the
// policy/history check, the response identity. A failure of commit 1 changes nothing. A
// failure (or panic) in commit 2 leaves only commit 1: the account's credentials are
// ended, the old password and the link still work, and no new session exists. The caller
// is told the link failed (ErrSetupPostVerdict wrapping a *PartialMutationError, answered
// like a dead link) and it can be used again. This gives up #3298's single
// all-or-nothing transaction for the revocation half only: that half is idempotent and
// never grants anything. What runs after commit 2 cannot report a failure: the cache
// eviction, password history and the session cap are best-effort and recover their own
// panics.
//
// Single use still holds: the consume is a conditional update inside commit 2, so of two
// concurrent consumes exactly one commits.
func (c *KeyorixCore) completePasswordSetup(ctx context.Context, tok *models.SetupToken, newPassword, userAgent, ip string, slotID *uint) (result *SetupConsumeResult, err error) {
	// A panic here (a storage read, or inside either transaction, which rolls back)
	// would reach Recovery's 500, which a dead token never gets: the status would say
	// the token was valid. At most commit 1 (the revocation) committed before a
	// recovered panic (everything after commit 2 recovers its own), so it is this
	// path's post-verdict error, answered like a dead token.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("SECURITY: setup token %d consume panicked after the token was validated; refusing it like a dead token: %v\n%s", tok.ID, panicText(r), debug.Stack())
			result, err = nil, fmt.Errorf("%w: %s: panicked: %v", ErrSetupPostVerdict, i18n.T("ErrorStorageFailed", nil), panicText(r))
		}
	}()
	if tok.SubjectUserID == nil {
		return nil, refuseSetup(errSetupRefusedWrongFlow, fmt.Errorf("%s: setup token has no subject account", i18n.T("ErrorValidation", nil)))
	}
	if tok.Purpose != SetupPurposeAccountSetup && tok.Purpose != SetupPurposePasswordResetLink {
		return nil, refuseSetup(errSetupRefusedWrongFlow, fmt.Errorf("%s: setup token purpose mismatch", i18n.T("ErrorValidation", nil)))
	}
	user, err := c.storage.GetUser(ctx, *tok.SubjectUserID)
	if err != nil {
		if storage.IsUserNotFound(err) {
			return nil, refuseSetup(errSetupRefusedAccount, fmt.Errorf("%s: %w", i18n.T("ErrorUserNotFound", nil), err))
		}
		return nil, fmt.Errorf("%w: %s: %w", ErrSetupPostVerdict, i18n.T("ErrorUserNotFound", nil), err)
	}
	// A suspended or deactivated account cannot be activated via a setup link: the
	// same gate every other login-class entry point applies, read before commit 1.
	if !user.IsActive || AccountLoginBlocked(user.ID, user.AccountState) {
		return nil, refuseSetup(errSetupRefusedAccount, fmt.Errorf("account suspended"))
	}
	// Externally-managed identities (SSO/SCIM) must not get a local password: it would
	// be a backdoor that authenticates at /auth/login and bypasses the IdP entirely.
	// This is the critical gate — even if a link was somehow issued, consuming it for a
	// federated account is refused.
	if user.ExternalID != "" {
		return nil, refuseSetup(errSetupRefusedExternal, fmt.Errorf("%s: this account is managed by an external identity provider; set a password through your IdP", i18n.T("ErrorValidation", nil)))
	}

	// Validate the password BEFORE consuming the token, so a policy rejection lets
	// the user retry with the same link instead of dead-ending on a spent token.
	if err := c.validateNewPassword(ctx, user, newPassword); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidSetupPassword, err)
	}

	// Accounts with any second factor (TOTP or a passkey) enrolled must NOT get an
	// auto-login session from a password reset — that would silently bypass MFA for
	// this session, mirroring exactly the gate Login applies after the password step
	// (see ErrMFARequired in auth.go). They get an MFA challenge instead, created in
	// the same transaction, and complete it via VerifyMFALogin (or the WebAuthn
	// ceremony) with the password just accepted.
	secondFactor := user.MFAEnabled || user.WebAuthnEnabled

	// Everything fallible that is not a write, before the transactions.
	var identity UserIdentity
	if !secondFactor {
		if identity, err = c.resolveLoginIdentityBeforeMint(ctx, user.ID); err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrSetupPostVerdict, i18n.T("ErrorStorageFailed", nil), err)
		}
	}
	hash, err := kdfmeter.GenerateFromPassword([]byte(newPassword), int(bcryptCost.Load()))
	if err != nil {
		return nil, refuseSetup(errSetupRefusedInternal, fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err))
	}
	now := c.now()
	var newState string // settled inside commit 2 (settlePasswordWriteState)
	var session *models.Session
	var challenge string
	var challengeRow *models.MFAChallenge
	if secondFactor {
		if challenge, err = generateSecureToken(); err != nil {
			return nil, refuseSetup(errSetupRefusedInternal, err)
		}
		challengeRow = &models.MFAChallenge{
			UserID: user.ID, TokenHash: sha256Hex(challenge), ExpiresAt: now.Add(mfaChallengeTTL), CreatedAt: now,
			LoginAttemptID: sharedLoginSlot(slotID),
		}
	} else if session, err = c.newSessionRow(user.ID, userAgent, ip, false); err != nil {
		return nil, refuseSetup(errSetupRefusedInternal, fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err))
	}

	// Commit 1: the narrowing, owed. revokeCredentials is shared with commit 2's
	// re-sweep; it collects what the auth cache must evict.
	revokeCredentials := func(tx storage.Storage) (pats []string, ev sessionEvictions, err error) {
		// A credential reset must invalidate every bearer class, PATs included.
		if pats, err = tx.RevokeAllPersonalAccessTokensForUser(ctx, user.ID); err != nil {
			return nil, ev, err
		}
		// Listed first (in a savepoint; a failed listing only widens the eviction), and
		// before a new session exists, so it is not in the list.
		ev = listSessionHashesInTx(ctx, tx, user.ID)
		if err := tx.DeleteSessionsForUserExcept(ctx, user.ID, 0); err != nil {
			return nil, ev, err
		}
		return pats, ev, nil
	}
	var revokedPATs []string
	var ev sessionEvictions
	settle, err := c.runOwedAuditMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		revokedPATs, ev = nil, sessionEvictions{} // fn may run again (the owed fallback)
		pats, sessions, err := revokeCredentials(tx)
		if err != nil {
			return err
		}
		// The link is re-read AFTER the delete: a statement that still reads it active
		// ran before any concurrent consume of it committed, so the delete (an earlier
		// statement) could not have seen the winner's new session, even under
		// PostgreSQL READ COMMITTED. A link whose state is no longer active (spent,
		// expired, superseded) rolls all of this back: a dead link revokes nothing.
		cur, err := tx.GetSetupTokenByID(ctx, tok.ID)
		if err != nil {
			if isPositiveNotFound(err) {
				return errSetupTokenAlreadyUsed
			}
			return err
		}
		if cur.State != SetupTokenActive {
			return errSetupTokenAlreadyUsed
		}
		revokedPATs, ev = pats, sessions
		c.writeAuditEventFullOn(ctx, tgt, EventUserCredentialsRevoked, tok.SubjectUserID, nil, nil, ip,
			fmt.Sprintf("setup link consume (purpose=%s) for user %d: every personal access token and session of the account ended before the new password is set",
				tok.Purpose, user.ID))
		return nil
	})
	if errors.Is(err, errSetupTokenAlreadyUsed) {
		return nil, refuseSetup(errSetupRefusedUsedLink, fmt.Errorf("%s: setup token already used", i18n.T("ErrorNotFound", nil)))
	}
	if err != nil {
		// The revocation may have committed and lost its acknowledgement: drop every
		// auth-cache entry of the user (over-evicting only costs a re-validation), so a
		// revoked credential is not served from the cache until its TTL.
		c.evictUserTokenCache(user.ID)
		return nil, fmt.Errorf("%w: %s: %w", ErrSetupPostVerdict, i18n.T("ErrorStorageFailed", nil), err)
	}
	// After the commit, so a rolled-back revocation never evicts a still-valid cache
	// entry; before the owed row and before commit 2, so it binds at once.
	c.invalidateTokenCache(revokedPATs...)
	c.evictSessionsAndAudit(ctx, user.ID, ev, evictTombstone, "setup consume")
	settle()

	// Commit 2: the grant, fail closed.
	revokedPATs, ev = nil, sessionEvictions{}
	err = c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		ok, err := tx.MarkSetupTokenConsumed(ctx, tok.ID, now)
		if err != nil {
			return err
		}
		if !ok {
			// Lost a race to a concurrent consumer (or spent between commit 1 and
			// here). Single use holds: refuse, and roll nothing forward. A dead
			// token, not a fault: returned as is (see below).
			return errSetupTokenAlreadyUsed
		}
		if err := tx.SetPasswordHash(ctx, user.ID, string(hash), now); err != nil {
			return err
		}
		// Conditional on the state read before both commits: an account suspended
		// since refuses the consume (nothing of commit 2 lands, no session) instead
		// of being reactivated by it (C12).
		settled, err := settlePasswordWriteState(ctx, tx, user.ID, user.AccountState, now)
		if err != nil {
			return err
		}
		newState = settled
		// The re-sweep: whatever was created with the old password since commit 1
		// ends with the password it was created under.
		pats, sessions, err := revokeCredentials(tx)
		if err != nil {
			return err
		}
		revokedPATs, ev = pats, sessions
		completed := fmt.Sprintf("account setup completed via %s", tok.Purpose)
		if secondFactor {
			if err := tx.CreateMFAChallenge(ctx, challengeRow); err != nil {
				return err
			}
			completed = fmt.Sprintf("account setup completed via %s (MFA required before session)", tok.Purpose)
		} else {
			created, err := tx.CreateSession(ctx, session)
			if err != nil {
				return err
			}
			session = created
		}
		c.writeAuditEventFullOn(ctx, tgt, "setup_token.consumed", tok.SubjectUserID, nil, nil, "",
			fmt.Sprintf("setup token consumed (purpose=%s, subject=%s)", tok.Purpose, tok.SubjectEmail))
		c.writeAuditEventFullOn(ctx, tgt, "account.setup_completed", &user.ID, nil, nil, ip, completed)
		return nil
	})
	if errors.Is(err, errSetupTokenAlreadyUsed) {
		return nil, refuseSetup(errSetupRefusedUsedLink, fmt.Errorf("%s: setup token already used", i18n.T("ErrorNotFound", nil)))
	}
	if errors.Is(err, ErrUserAccountStateConflict) {
		// Suspended or deprovisioned after the read above: refused exactly like an
		// account that was blocked at the read. Commit 1 (narrowing only) stands.
		return nil, refuseSetup(errSetupRefusedAccount, fmt.Errorf("account suspended: %w", err))
	}
	if err != nil {
		// A transaction that reports an error may still have committed (a lost
		// acknowledgement, #2844's rule for the session insert, here for the whole
		// grant). It is all-or-nothing, so the row this call built is present
		// exactly when everything else committed with it, its audit rows included:
		// then the consume succeeded and is delivered, never reported as failed over
		// a spent link and a live, undelivered session.
		// The error says which of the three it was, and only what is true of it.
		landing, delivered := c.setupConsumeLanded(ctx, user.ID, ip, session, challengeRow, err)
		switch {
		case delivered:
			c.flushDeliveredAudit(err)
		case landing == writeLanded:
			// Committed, but the client left first and the session was deleted
			// (its audit rows were flushed by the read-back). The grant stands, so
			// its after-commit steps run, on undoContext: the request is gone.
			uctx, cancel := undoContext(ctx)
			defer cancel()
			c.afterSetupGrant(uctx, user.ID, string(hash), now, revokedPATs, ev)
			return nil, fmt.Errorf("%w: %w: %w", ErrSetupPostVerdict, ErrSetupAppliedSessionUndelivered, err)
		case landing == writeLandingUnknown:
			// Over-evict, as after commit 1's unacknowledged revocation: commit 2's
			// re-sweep may have revoked credentials still in the auth cache.
			c.evictUserTokenCache(user.ID)
			return nil, fmt.Errorf("%w: %w: %w", ErrSetupPostVerdict, ErrSetupOutcomeUnknown, err)
		default:
			return nil, fmt.Errorf("%w: %w", ErrSetupPostVerdict, &PartialMutationError{
				Applied: "credential revocation", NotApplied: "new password and sign-in", Err: err,
			})
		}
	}
	user.PasswordHash = string(hash)
	user.PasswordChangedAt = &now
	user.AccountState = newState
	user.UpdatedAt = now

	// Committed. Nothing below can report a failure.
	c.afterSetupGrant(ctx, user.ID, string(hash), now, revokedPATs, ev)
	if secondFactor {
		return &SetupConsumeResult{User: user, MFAChallenge: challenge}, ErrMFARequired
	}
	c.enforceSessionLimitBestEffort(ctx, user.ID)
	return &SetupConsumeResult{Session: session, User: user, Identity: identity}, nil
}

// errSetupTokenAlreadyUsed is the consume transaction's lost-race refusal.
var errSetupTokenAlreadyUsed = errors.New("setup token already used")

// errInvitationAcceptRaceLost rolls back the accept transaction when the
// conditional update found the invitation no longer pending: nothing was written,
// so the transaction owes no audit row.
var errInvitationAcceptRaceLost = errors.New("invitation is no longer pending")

// afterSetupGrant runs the steps that follow a committed password-setup grant:
// evict what commit 2's re-sweep revoked from the auth cache and record the new
// password in the history. Best-effort; nothing in it can report a failure.
func (c *KeyorixCore) afterSetupGrant(ctx context.Context, userID uint, hash string, now time.Time, revokedPATs []string, ev sessionEvictions) {
	c.invalidateTokenCache(revokedPATs...)
	c.evictSessionsAndAudit(ctx, userID, ev, evictTombstone, "setup consume")
	if c.passwordPolicy.HistoryCount > 0 {
		besteffort.Run(ctx, "setup_consume.AddPasswordHistory", func() error {
			return c.storage.AddPasswordHistory(ctx, userID, hash, now)
		})
		besteffort.Run(ctx, "setup_consume.PrunePasswordHistory", func() error {
			return c.storage.PrunePasswordHistory(ctx, userID, c.passwordPolicy.HistoryCount)
		})
	}
}

// setupConsumeLanded reads back whether completePasswordSetup's transaction
// committed although it returned txErr, by looking up the one row the call
// built: the session by its token (sessionWriteOutcome, which also replaces
// *session with the stored row) or the MFA challenge by its hash. The
// transaction is all-or-nothing, so the row's landing is the grant's:
//   - writeLanded, delivered: committed and answered as a success.
//   - writeLanded, not delivered: committed, but the request was gone and the
//     session was deleted as undelivered; the new password stands.
//   - writeNotLanded: nothing of the grant committed.
//   - writeLandingUnknown: the lookup failed (audited as
//     auth.undelivered_session_unresolved); the caller fails closed and must
//     not claim either outcome.
//
// Panic-safe: a panicking lookup is writeLandingUnknown.
func (c *KeyorixCore) setupConsumeLanded(ctx context.Context, userID uint, ip string, session *models.Session, challenge *models.MFAChallenge, txErr error) (landing writeLanding, delivered bool) {
	if challenge == nil {
		row, landing := c.sessionWriteOutcome(ctx, session.SessionToken, userID, ip, "setup consume", txErr)
		if row == nil {
			return landing, false
		}
		*session = *row
		return writeLanded, true
	}
	// An MFA challenge grants nothing by itself (the second factor is still
	// owed), so a landed one is answered as delivered on the request context.
	landing = writeLandingUnknown
	uid := userID
	besteffort.Run(ctx, "setup_consume.challengeLanded", func() error {
		got, err := c.storage.GetActiveMFAChallenge(ctx, challenge.TokenHash, c.now())
		if err == nil && got != nil {
			landing = writeLanded
			return nil
		}
		if err == nil || credentialRowGone(err) {
			landing = writeNotLanded
			return nil
		}
		log.Printf("SECURITY: setup consume for user %d failed (%v), and whether its MFA challenge was written could not be checked: %v", userID, txErr, err)
		c.writeAuditEventFailed(ctx, EventUndeliveredSessionUnresolved, &uid, nil, ip,
			fmt.Sprintf("setup consume for user %d failed, and whether its MFA challenge was written could not be checked", userID))
		return err
	})
	return landing, landing == writeLanded
}

// completeInvitationAccept handles invitation_accept: lazily create the invited
// account (ADR-024/ADR-028), accept the invitation, create a project membership
// honouring the validation mode snapshotted at invite time (which grants the role
// when the mode lands it active), and auto-log the user in.
func (c *KeyorixCore) completeInvitationAccept(ctx context.Context, tok *models.SetupToken, newPassword, userAgent, ip string) (*SetupConsumeResult, error) {
	if tok.InvitationID == nil {
		return nil, refuseSetup(errSetupRefusedWrongFlow, fmt.Errorf("%s: invitation token has no invitation", i18n.T("ErrorValidation", nil)))
	}
	inv, err := c.storage.GetProjectInvitation(ctx, *tok.InvitationID)
	if err != nil {
		// Only a positive "no such row" is a verdict on the invitation. A read fault
		// is post-verdict (the token was valid) and typed as a storage fault, so the
		// handler audits it setup_token.consume_error, not as a dead link
		// (AUTH-ENDPOINT-OUTAGE-1). The client answer is the same either way.
		if isPositiveNotFound(err) {
			return nil, refuseSetup(errSetupRefusedInvitation, fmt.Errorf("%s: invitation not found", i18n.T("ErrorNotFound", nil)))
		}
		return nil, fmt.Errorf("%w: %w", ErrSetupPostVerdict, classifyReadError(err, "invitation not found"))
	}
	// Lazy-expire an overdue invite, then require it still be pending. Best-effort:
	// if a concurrent revoke/accept already resolved this invitation, that
	// transition wins and the conditional write no-ops; the state check below
	// still refuses to proceed either way.
	c.expireInvitationIfOverdue(ctx, inv)
	if inv.State != InvitationPending {
		return nil, refuseSetup(errSetupRefusedInvitation, fmt.Errorf("%s: invitation is %s", i18n.T("ErrorValidation", nil), inv.State))
	}

	// SECURITY: if an account already exists for this email, the invite link must NOT
	// log them in — that would bypass their real password. Reject and route them to
	// the normal add-member flow. Fail CLOSED: a lookup error that is NOT a clean
	// "not found" must abort rather than be read as "no account" (which would let a
	// transient store error slip the guard and mint a duplicate identity). Email
	// matching is case-insensitive (see GetUserByEmail) so "Bob@x" cannot evade a
	// "bob@x" invite. The message is deliberately generic (the HTTP layer keeps this
	// endpoint from being an account-existence oracle).
	existing, eerr := c.storage.GetUserByEmail(ctx, inv.Email)
	if eerr == nil && existing != nil {
		return nil, refuseSetup(errSetupRefusedInvitation, fmt.Errorf("%s: an account already exists for this email; ask an admin to add you to the project directly", i18n.T("ErrorValidation", nil)))
	}
	if eerr != nil && !isUserNotFound(eerr) {
		return nil, fmt.Errorf("%w: %w", ErrSetupPostVerdict, classifyReadError(eerr, "account lookup failed"))
	}

	// Lazily create the account with the chosen password (active — they just set it).
	// SECURITY (#155): create the account BEFORE consuming the token, not after. If a
	// concurrent account-creation for the same email (e.g. another invite, an admin
	// directly adding the address) wins the race, CreateUser fails here and the token
	// is left untouched, so the legitimate holder can retry the SAME link — at which
	// point the GetUserByEmail guard above now sees the winning account and returns
	// the clean "account already exists" message instead of a dead "token already
	// used" error. Consuming up front (the previous order) permanently burned the
	// invite link for the loser of that race even though nothing unsafe happened.
	// #3546 (#3554 review follow-up 2): an invitation created before #3546 may name
	// a role its scope now refuses (a project role as the global system role).
	// Refuse it HERE, before the account is created and the token spent: failing
	// in applyInvitationGrants below would burn the link and create (then delete)
	// an account for an invitation that can never be accepted. The client still
	// gets the generic setup-link answer; the reason is in the audit row.
	if err := c.requireInvitationGrantScopesValid(ctx, inv); err != nil {
		return nil, refuseSetup(errSetupRefusedInvitation, err)
	}
	// #4507: a suspended (or otherwise inactive) inviter's invitation grants
	// nothing. Refused before anything is written, so the same link works again
	// once the inviter is reactivated; applyInvitationGrants re-checks.
	if err := c.requireInviterActive(ctx, inv); err != nil {
		// A read FAULT is post-verdict (the token was valid), so the handler audits
		// it setup_token.consume_error, not as a dead link (AUTH-ENDPOINT-OUTAGE-1).
		if errors.Is(err, ErrStorageReadUnavailable) {
			return nil, fmt.Errorf("%w: %w", ErrSetupPostVerdict, err)
		}
		return nil, refuseSetup(errSetupRefusedInvitation, err)
	}
	username, err := c.deriveUsername(ctx, inv.Email)
	if err != nil {
		return nil, refuseSetup(errSetupRefusedInternal, err)
	}
	// Validate the password before creating the account or consuming the link (a weak
	// password must not burn it). No account exists yet, so this is policy-only (no
	// history to check), but against the identity CreateUser will build: checked
	// without it, a password embedding the invitee's own email passed here and was
	// refused inside CreateUser, which the handler answers as a dead link.
	displayName := displayNameFromEmail(inv.Email)
	if refusal := c.refuseUnmetRules(newPassword, &models.User{Username: username, Email: inv.Email, DisplayName: displayName}); refusal != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidSetupPassword, refusal)
	}
	// The account and its user.created row commit together (createUser's audited
	// path, #4718): a refused row creates nothing and the link stays live, so the
	// refusal is post-verdict (answered like a dead link, the invitee retries).
	// Actor 0: self-service, the invitee (not yet an account) consumes their own
	// invite link.
	noActor := uint(0)
	user, err := c.createUser(ctx, &CreateUserRequest{
		Username:    username,
		Email:       inv.Email,
		DisplayName: displayName,
		Password:    newPassword,
	}, &noActor, 0)
	if errors.Is(err, ErrMutationAuditUnavailable) {
		return nil, fmt.Errorf("%w: %w", ErrSetupPostVerdict, err)
	}
	if err != nil {
		return nil, refuseSetup(errSetupRefusedInternal, fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err))
	}

	// From here on the account exists, so every step runs through
	// runInvitationAcceptStep (#4409): a panic in it comes back as that step's
	// error and is undone like one. Recovered further up (completeValidSetupToken),
	// it skipped abandonInvitationAccept and left a live account that could log in.

	// Consume the token (single-use, atomic) now that the account exists. tok was
	// already inspected by CompleteSetup, so consume it directly (no re-lookup).
	// A failure here removes the account just created (#155's retry of the SAME link
	// must not then hit the "account already exists" guard above).
	if err := runInvitationAcceptStep(invitationAcceptStepConsume, func() error {
		return c.consumeInspectedToken(ctx, tok, SetupPurposeInvitationAccept)
	}); err != nil {
		return nil, c.abandonInvitationAccept(ctx, inv, user, invitationAcceptStepConsume, err)
	}

	// Materialize the invitation's grants under the invite-time validation mode. For a
	// project-scoped invite that's the single project role; for a global invite it's
	// the system role plus every project assignment (ADR-024). This grants project
	// roles immediately when the mode (e.g. open) lands them active; under allowlist a
	// membership starts in `invited` for an admin to advance. Done BEFORE flipping the
	// invitation to accepted: if any grant fails, the invitation stays pending
	// (resendable / revocable) rather than being falsely marked accepted with no
	// grants behind it.
	if err := runInvitationAcceptStep(invitationAcceptStepGrant, func() error {
		return c.applyInvitationGrants(ctx, inv, user.ID)
	}); err != nil {
		// Session O follow-up (2026-09-29, coordinator hand-found candidate): the
		// setup token that led here is already spent (single-use, by design) --
		// without reverting the account, the invitee is stuck permanently: the SAME
		// link can't be replayed (token consumed), and a resent link (a fresh token
		// for this same still-pending invitation) hits the "account already exists"
		// guard above on the very next attempt, with no self-service way out. The
		// account is soft-deleted so a resend starts clean — both the email and
		// username uniqueness indexes are partial (`WHERE deleted_at IS NULL`, see
		// models.User's own doc comments), so a subsequent CreateUser for the same
		// address does not collide with the deleted row. A global invite grants in
		// several commits, so a grant made before the failing one is reverted first
		// (it would otherwise stay on the deleted account and come back with a
		// RestoreUser), and the error says what happened instead of passing on the
		// grant's own "nothing was changed, retry" (CORE-REVOCATION-TAILS-1 item 4).
		return nil, c.abandonInvitationAccept(ctx, inv, user, invitationAcceptStepGrant, err)
	}

	// Mark the invitation accepted (only now that account + membership both exist).
	// Conditional on the invitation still being pending (#412): the grants above
	// were already applied, so if an admin's RevokeInvitation won a concurrent race
	// and flipped the row to revoked in the window since the pending check at the
	// top of this function, this write must not silently re-establish "accepted"
	// over a revoke — and the grant that already landed must not survive it.
	//
	// The accept and its invitation.accepted row commit together (#4718,
	// AUDIT-FAILCLOSED-LOGIN-1): a refused row leaves the invitation pending, and
	// the accept is undone below like any failed write.
	now := c.now()
	inv.State = InvitationAccepted
	inv.AcceptedAt = &now
	var ok bool
	uerr := runInvitationAcceptStep(invitationAcceptStepAccept, func() error {
		err := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
			var werr error
			if ok, werr = tx.UpdateProjectInvitation(ctx, inv); werr != nil {
				return werr
			}
			if !ok {
				return errInvitationAcceptRaceLost
			}
			c.auditProjectScopedOn(ctx, tgt, "invitation.accepted", user.ID, inv.ProjectID,
				fmt.Sprintf("invitation %d accepted by %s (user %d)", inv.ID, inv.Email, user.ID))
			return nil
		})
		if errors.Is(err, errInvitationAcceptRaceLost) {
			ok = false
			return nil
		}
		return err
	})
	if uerr != nil {
		// An error does not say the write did not commit (#4409 shape 3): undoing an
		// accept that landed left the invitation accepted with no account and no
		// grant, which the inviter cannot resend. Read it back, as userCreateLanded
		// does for the account.
		switch landed, state, rerr := c.invitationAcceptLanded(ctx, inv.ID); {
		case landed:
			// Committed: the accept stands, with its account and grants, and its
			// invitation.accepted row committed with it: forward it now.
			log.Printf("invitation %d: marking it accepted reported %v but it reads accepted; the accept committed", inv.ID, uerr)
			c.flushDeliveredAudit(uerr)
			ok, uerr = true, nil
		case rerr == nil && state != InvitationPending:
			// Not ours: a concurrent revoke or expiry won. The race path below.
			ok, uerr = false, nil
		case rerr != nil:
			uerr = fmt.Errorf("%w (and reading the invitation back failed too: %v)", uerr, rerr)
		}
	}
	if uerr != nil {
		// The write did not land (or could not be read back): the grants are live
		// but the invitation reads pending. Undo them and the account, like a failed
		// grant, so a resend starts clean. Fail closed when the read-back failed: no
		// live account is left behind an invitation nobody marked accepted.
		inv.State, inv.AcceptedAt = InvitationPending, nil
		return nil, c.abandonInvitationAccept(ctx, inv, user, invitationAcceptStepAccept, uerr)
	}
	if !ok {
		// Lost the race: the invitation was concurrently revoked (or lazily
		// expired) after the grants above were applied. Best-effort revoke the
		// membership/role(s) just granted so a revoked invitation can't leave a
		// live grant behind, then fail closed — no session is minted below. The
		// undo runs on undoContext, like abandonInvitationAccept's.
		ctx, cancel := undoContext(ctx)
		defer cancel()
		reverted := "reverted the grant(s) just made"
		if !c.revertInvitationAcceptGrants(ctx, inv, user.ID) {
			reverted = "could NOT revert every grant just made (MANUAL CLEANUP REQUIRED, see invitation.accept_race_revoke_failed)"
		}
		// The account created for this accept goes too (AUDIT-503-MAP-1): with no grant,
		// no accepted invitation and a spent link it would be an orphan that can still
		// log in and shows in every user list. The invitation stays as the winner left
		// it (revoked or expired): unlike a failed step, nobody should resend it.
		account := fmt.Sprintf("the account created for it (user %d) was removed", user.ID)
		if !c.removeInvitationAcceptAccount(ctx, inv, user, "the invitation was concurrently revoked/resolved, ending the accept") {
			account = fmt.Sprintf("the account created for it (user %d) could NOT be removed (MANUAL CLEANUP REQUIRED, see invitation.accept_orphaned_account_cleanup_failed)", user.ID)
		}
		c.auditProjectScoped(ctx, "invitation.accept_race_reverted", user.ID, inv.ProjectID,
			fmt.Sprintf("invitation %d was concurrently revoked/resolved while %s (user %d) was accepting it; %s; %s", inv.ID, inv.Email, user.ID, reverted, account))
		return nil, refuseSetup(errSetupRefusedInvitation, fmt.Errorf("%s: this invitation was revoked", i18n.T("ErrorValidation", nil)))
	}

	// The token is spent: a panic in the insert is answered like its error
	// (#3277 follow-up, mintAuditedLoginSession), never the Recovery 500 a dead
	// token cannot get. The session commits with its invitation.accept_signed_in
	// row (AUDIT-INVENTORY-REPRO-1), as the second-factor logins commit theirs:
	// the transport's auth.login comes after delivery and is best effort, so a
	// refused row rolls the session back and takes the sign-in-failed path below.
	uid, pid := user.ID, inv.ProjectID
	session, err := c.mintAuditedLoginSession(ctx, user.ID, userAgent, ip, func(tgt auditTarget) {
		c.writeAuditEventFullOn(ctx, tgt, EventInvitationAcceptSignedIn, &uid, nil, &pid, ip,
			fmt.Sprintf("user %s (user %d) signed in by accepting invitation %d", user.Username, uid, inv.ID))
	})
	if err != nil {
		// Everything else committed: the account exists with its grants and the
		// invitation is accepted. Only the automatic sign-in failed, so the
		// transport answers "log in with your new password", not the dead link
		// (#4409 shape 2): the link is spent and a retry of it cannot succeed.
		return nil, fmt.Errorf("%w: %s: invitation %d was accepted and account %d created with its grants, but signing in failed; log in with the new password: %w",
			ErrInvitationAcceptedSignInFailed, i18n.T("ErrorStorageFailed", nil), inv.ID, user.ID, err)
	}
	return &SetupConsumeResult{Session: session, User: user}, nil
}

// EventInvitationAcceptSignedIn records the automatic sign-in of an invitation
// accept; it commits with the session it records (completeInvitationAccept).
const EventInvitationAcceptSignedIn = "invitation.accept_signed_in"

// The steps of completeInvitationAccept that can fail after the account exists.
const (
	invitationAcceptStepConsume = "spending the setup link"
	invitationAcceptStepGrant   = "granting the invitation's roles"
	invitationAcceptStepAccept  = "marking the invitation accepted"
)

// runInvitationAcceptStep runs one step of completeInvitationAccept that comes
// after the account was created and returns its error, or, when it panics, an
// error naming the step (#4409), the way mintAuditedLoginSessionFor answers a panic
// in the session insert. The caller then undoes the accept as it does for the error.
// Whatever the step wrote before the panic is what the same write's error leaves.
func runInvitationAcceptStep(step string, fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("SECURITY: invitation accept: %s panicked after the account was created; undoing the accept: %v\n%s",
				step, panicText(r), debug.Stack())
			err = fmt.Errorf("%s: %s panicked: %v", i18n.T("ErrorStorageFailed", nil), step, panicText(r))
		}
	}()
	return fn()
}

// invitationAcceptLanded reads the invitation back after marking it accepted
// reported an error, and reports whether that write committed (it reads
// accepted: this accept spent the only live link, so nobody else accepted it) and
// the state it reads. A failed or panicking read is rerr, never "landed".
func (c *KeyorixCore) invitationAcceptLanded(ctx context.Context, invitationID uint) (landed bool, state string, rerr error) {
	rerr = runInvitationAcceptStep("reading the invitation back", func() error {
		got, err := c.storage.GetProjectInvitation(ctx, invitationID)
		if err != nil {
			return err
		}
		if got == nil {
			return fmt.Errorf("invitation %d read back as nothing", invitationID)
		}
		state = got.State
		return nil
	})
	if rerr != nil {
		return false, "", rerr
	}
	return state == InvitationAccepted, state, nil
}

// revertInvitationAcceptGrants is revokeInvitationGrants for the undo paths of
// completeInvitationAccept: a panic in it counts as a revert that did not
// complete (reported MANUAL CLEANUP), so the account is still removed after it.
// It runs on undoContext: a cancelled request must not leave the grants live.
func (c *KeyorixCore) revertInvitationAcceptGrants(ctx context.Context, inv *models.ProjectInvitation, userID uint) (complete bool) {
	ctx, cancel := undoContext(ctx)
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			log.Printf("SECURITY: invitation %d: reverting the grants of user %d panicked: %v\n%s", inv.ID, userID, panicText(r), debug.Stack())
			c.auditProjectScopedFailed(ctx, eventInvitationRaceRevokeFailed, userID, inv.ProjectID,
				fmt.Sprintf("reverting the grants made to user %d by invitation %d panicked — MANUAL CLEANUP REQUIRED", userID, inv.ID))
			complete = false
		}
	}()
	return c.revokeInvitationGrants(ctx, inv, userID)
}

// ErrInvitationAcceptAbandoned is returned (wrapped) by an invitation accept that
// failed after it had created the account: the account was removed again and any
// grant already made reverted (abandonInvitationAccept). The error text says what
// happened and what the invitee must do next. It never wraps the failing step's
// error, whose own text ("nothing was changed, retry") would not be true of the
// accept as a whole.
var ErrInvitationAcceptAbandoned = errors.New("invitation accept failed after the account was created")

// ErrInvitationAcceptedSignInFailed is returned (wrapped) by an invitation accept
// that committed (the account, its grants and the accepted invitation) and then
// failed to mint the login session. Nothing is undone: the invitee logs in with
// the password just set. The HTTP layer says so instead of the dead-link answer.
var ErrInvitationAcceptedSignInFailed = errors.New("invitation accepted, but signing in failed")

// abandonInvitationAccept undoes a failed invitation accept once the account exists:
// every grant the invitation made is reverted (revokeInvitationGrants: owed
// revocations, never blocked by the audit log; a grant never made is skipped), then
// the account is soft-deleted. The invitation itself is left pending, so the inviter
// can resend it. The outcome, including whatever could NOT be undone, is in the
// returned error and in an invitation.accept_failed audit row. The undo runs on
// undoContext: a client gone after the account committed (often the cause of
// the failed step) must not leave the account or a grant behind.
func (c *KeyorixCore) abandonInvitationAccept(ctx context.Context, inv *models.ProjectInvitation, user *models.User, step string, cause error) error {
	ctx, cancel := undoContext(ctx)
	defer cancel()
	reverted := true
	if step != invitationAcceptStepConsume { // nothing is granted before the token is spent
		reverted = c.revertInvitationAcceptGrants(ctx, inv, user.ID)
	}
	log.Printf("SECURITY: invitation %d: %s failed for user %d: %v", inv.ID, step, user.ID, cause)
	removed := c.removeInvitationAcceptAccount(ctx, inv, user,
		fmt.Sprintf("%s failed for %s (user %d): %s", step, inv.Email, user.ID, invitationAcceptAuditCause(cause)))
	var b strings.Builder
	fmt.Fprintf(&b, "invitation %d for %s could not be accepted: %s failed (%s). ", inv.ID, inv.Email, step, invitationAcceptAuditCause(cause))
	if step != invitationAcceptStepConsume {
		if reverted {
			b.WriteString("Every role it had granted was reverted. ")
		} else {
			b.WriteString("Some role it had granted could NOT be reverted (MANUAL CLEANUP REQUIRED, see the audit log). ")
		}
	}
	if removed {
		fmt.Fprintf(&b, "The account created for it (user %d) was removed. ", user.ID)
	} else {
		fmt.Fprintf(&b, "The account created for it (user %d) could NOT be removed (MANUAL CLEANUP REQUIRED). ", user.ID)
	}
	if step == invitationAcceptStepConsume {
		b.WriteString("Retry the setup link; if it was used meanwhile, ask the inviter to resend the invitation.")
	} else {
		b.WriteString("The setup link is used up: the inviter must resend the invitation, which is still pending.")
	}
	msg := b.String()
	c.auditProjectScopedFailed(ctx, "invitation.accept_failed", user.ID, inv.ProjectID, msg)
	// The returned error also names the cause; the audit row names it only by a fixed text.
	return fmt.Errorf("%w: %s Cause: %s", ErrInvitationAcceptAbandoned, msg, invitationAcceptCause(cause))
}

// removeInvitationAcceptAccount soft-deletes the account an invitation accept created
// for itself, once that accept can no longer succeed, and reports whether it could.
// A failed removal leaves a live account that nothing grants and nothing will
// complete, so it is reported loudly (invitation.accept_orphaned_account_cleanup_failed,
// MANUAL CLEANUP REQUIRED) rather than swallowed, and so is a panic in it (#4409).
// what says why the accept ended.
//
// What CreateUser gave the account goes with it, in the same transaction (#4410):
// its baseline system_viewer role (a RestoreUser would otherwise bring it back)
// and its password-history row. Either all of it is removed or none is.
//
// Deliberately NOT undone, by design (#4410):
//   - the spent setup link: a consumed token never becomes live again. Reviving it
//     would make single use depend on every later step succeeding; the inviter
//     resends instead, which issues a fresh link for the still-pending invitation.
//   - the per-IP LoginAttempt slot: the handler answers this failure like a dead
//     link and charges it like one, so the answer never tells the caller the token
//     was valid (INV-HTTP-login-budget-counts-failures-only).
//   - a project membership the grant had created stays as a revoked row
//     (revokeInvitationGrants, revokeInvitationMembershipRow): it grants nothing
//     and does not block a resend (the active-membership index excludes revoked
//     rows).
func (c *KeyorixCore) removeInvitationAcceptAccount(ctx context.Context, inv *models.ProjectInvitation, user *models.User, what string) bool {
	derr := runInvitationAcceptStep("removing the account", func() error {
		return c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
			if err := tx.DeleteUser(ctx, user.ID); err != nil {
				return err
			}
			// The baseline grant is best-effort in CreateUser, so it may be absent.
			role, err := tx.GetRoleByName(ctx, "system_viewer")
			if err != nil && !isPositiveNotFound(err) {
				return err
			}
			if err == nil {
				if err := tx.RemoveRole(ctx, user.ID, role.ID, Scope{}); err != nil && !errors.Is(err, storage.ErrRoleNotAssigned) {
					return err
				}
			}
			return tx.PrunePasswordHistory(ctx, user.ID, 0)
		})
	})
	if derr == nil {
		return true
	}
	log.Printf("SECURITY: invitation %d: cleaning up the account of user %d failed: %v", inv.ID, user.ID, derr)
	c.auditProjectScopedFailed(ctx, "invitation.accept_orphaned_account_cleanup_failed", user.ID, inv.ProjectID,
		fmt.Sprintf("invitation %d: %s -- AND cleaning up the resulting account also failed -- MANUAL CLEANUP REQUIRED (delete or complete this account by hand, or the invitee is stuck)",
			inv.ID, what))
	return false
}

// invitationAcceptCause names a failing step's error for the error abandonInvitationAccept
// returns. A grant refused by the audit log says so in its own words: its error text
// ("nothing was changed, retry") is true of that one grant, not of the accept. Any other
// error is named by its text (logged and returned, never audited).
func invitationAcceptCause(err error) string {
	if errors.Is(err, ErrMutationAuditUnavailable) {
		return "the audit log could not record the grant"
	}
	return err.Error()
}

// invitationAcceptAuditCause is invitationAcceptCause for the invitation.accept_failed and
// account-cleanup audit rows: any other error's text stays in the server log, since it can
// come from storage and quote row data (INV-CORE-audit-description-no-external-error-text).
func invitationAcceptAuditCause(err error) string {
	if errors.Is(err, ErrMutationAuditUnavailable) {
		return "the audit log could not record the grant"
	}
	return "an internal error, see the server log"
}

// expireInvitationIfOverdue lazily marks an invitation expired when it is still
// pending but past its deadline. Best-effort: a concurrent revoke/accept may
// have already transitioned the state, in which case the conditional write
// no-ops. The caller must re-check inv.State after this returns.
func (c *KeyorixCore) expireInvitationIfOverdue(ctx context.Context, inv *models.ProjectInvitation) {
	if inv.State == InvitationPending && inv.ExpiresAt != nil && c.now().After(*inv.ExpiresAt) {
		inv.State = InvitationExpired
		_, _ = c.storage.UpdateProjectInvitation(ctx, inv)
	}
}

// deriveUsername builds a unique, alphanumeric username from an email's local part,
// appending a numeric suffix on collision. Best-effort: CreateUser re-checks
// uniqueness, so a racy lookup at worst surfaces there.
func (c *KeyorixCore) deriveUsername(ctx context.Context, email string) (string, error) {
	base := sanitizeUsername(localPart(email))
	if len(base) < 3 {
		base += "user"
	}
	candidate := base
	for i := 1; i <= 1000; i++ {
		if _, err := c.storage.GetUserByUsername(ctx, candidate); err != nil {
			return candidate, nil // not found → available
		}
		candidate = fmt.Sprintf("%s%d", base, i)
	}
	return "", fmt.Errorf("%s: could not derive a unique username for %s", i18n.T("ErrorValidation", nil), email)
}

// localPart returns the part of an email before '@' (or the whole string if none).
func localPart(email string) string {
	if i := strings.IndexByte(email, '@'); i > 0 {
		return email[:i]
	}
	return email
}

// sanitizeUsername lowercases and keeps only [a-z0-9].
func sanitizeUsername(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// displayNameFromEmail derives a human-facing default name from an email.
func displayNameFromEmail(email string) string {
	if lp := localPart(email); lp != "" {
		return lp
	}
	return email
}

// isUserNotFound reports whether err is the storage layer's "user not found"
// signal (#504) — LocalStorage's wrapped ErrUserNotFound sentinel. Used to fail
// closed on a real lookup error while treating a clean miss as "no existing
// account". See storage.IsUserNotFound.
func isUserNotFound(err error) bool {
	return storage.IsUserNotFound(err)
}
