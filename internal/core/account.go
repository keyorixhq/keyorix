// account.go — Self-service account operations for the authenticated user.
//
// These power the "My Account" page (ADR-021) and are deliberately scoped to the
// caller's own user ID: the HTTP layer never forwards a target user ID, role, or
// active flag from the request body. For admin user management see users.go.
package core

import (
	"context"
	"errors"
	"fmt"
	"log"
	"runtime/debug"
	"slices"
	"time"

	"github.com/keyorixhq/keyorix/internal/besteffort"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/kdfmeter"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// UpdateOwnProfile updates the caller's display name and email only. It delegates
// to UpdateUser (which enforces email uniqueness) but constructs the request from
// the authenticated userID, so a caller can never change username/is_active or
// target another user.
//
// An email change additionally requires the caller's current password, mirroring
// ChangePassword's re-authentication check. The email is often the recovery/identity
// anchor (password reset delivery, SSO account linking — see ADR-052/ADR-053 related
// fixes) so a hijacked session (stolen cookie/token, unattended device) must not be
// able to silently repoint it to an attacker-controlled address and ride the
// password-reset flow to full takeover. Display-name-only changes are unaffected and
// need no password. currentPassword is ignored when the email is not changing.
func (c *KeyorixCore) UpdateOwnProfile(ctx context.Context, userID uint, displayName, email, currentPassword string) (*models.User, error) {
	if userID == 0 {
		return nil, validationErrorf("%s: %s", i18n.T("ErrorValidation", nil), "user ID is required")
	}
	// reauthed is the account whose bare current password (no second factor)
	// authorised an email change; its lockout clear follows the update.
	var reauthed *models.User
	if email != "" {
		user, err := c.storage.GetUser(ctx, userID)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", i18n.T("ErrorUserNotFound", nil), err)
		}
		if email != user.Email {
			// For accounts with ANY second factor enrolled (TOTP or WebAuthn/passkey),
			// require a TOTP code or password via requireReauth (the same bar as
			// DisableMFA / DeleteWebAuthnCredential). The email is the password-reset
			// anchor and SSO linking key: redirecting it to an attacker-controlled
			// address with only a stolen session suffices for full account takeover.
			// Password-only re-auth is too weak when a second factor is enrolled.
			// Checking user.MFAEnabled alone (as this used to) let a WebAuthn-only
			// account (MFAEnabled=false, WebAuthnEnabled=true) fall through to the
			// bare bcrypt branch below, bypassing the second-factor requirement
			// requireReauth's own doc comment says is mandatory once any second
			// factor is enrolled. For accounts with no second factor at all, fall
			// back to the bcrypt password check.
			if user.MFAEnabled || user.WebAuthnEnabled {
				if err := c.requireReauth(ctx, user, currentPassword, "email_change"); err != nil {
					return nil, err
				}
			} else if err := c.verifyCurrentPassword(ctx, user, currentPassword); err != nil {
				return nil, err
			} else {
				reauthed = user
			}
		} else {
			// Unchanged on the row the re-auth decision was made on: nothing to write.
			// Passed on, UpdateUser would compare it with its own later read, and an
			// email change committing in between (the web page always resends the
			// email) would make this an email change that skipped re-auth (#2654,
			// FIX-USER-ROW-NARROW-1).
			email = ""
		}
	}
	updated, err := c.UpdateUser(ctx, &UpdateUserRequest{
		ID:          userID,
		ActorID:     userID,
		DisplayName: displayName,
		Email:       email,
	})
	if err != nil {
		return nil, err
	}
	if reauthed != nil {
		// The password was full authentication for this account (no second
		// factor) and the change has committed: reset the lockout like a
		// delivered password login does (AUTH-PW-BUDGET).
		besteffort.Run(ctx, "account.UpdateOwnProfile.clearLoginFailures", func() error { c.clearLoginFailures(ctx, reauthed); return nil })
	}
	return updated, nil
}

// verifyCurrentPassword checks the caller's current password for a self-service
// credential change (ChangePassword, and UpdateOwnProfile's email change on an
// account with no second factor) against the same per-account lockout a password
// login uses (AUTH-PW-BUDGET). Both endpoints are reachable with nothing but a
// bearer token, and used a bare bcrypt comparison: a stolen session could guess
// the account's password with no bound at all.
//
// It is VerifyPasswordCredentials' lockout handling for a caller that is already
// identified: refused while the account is locked, even with the right password
// (spending an equivalent bcrypt first, so the lock is not a timing signal); a
// wrong password is counted by recordFailedLogin; a match re-checks the lock
// under recordFailedLogin's serialization (recheckLockAfterCredentialMatched),
// as authenticatePasswordLogin does before it mints.
//
// Every refusal wraps ErrIncorrectCurrentPassword, so the client gets the answer
// a wrong password already got: a locked account, and a storage fault in the
// re-check after a match (counted; ErrLoginPostVerdict stays in the chain for
// the audit), look exactly like a wrong password, as on /auth/login. It never
// clears the counter: the caller does that once its change has committed, and
// only when the password alone is full authentication (no second factor). A
// correct password on an MFA account must not reset the counter its second
// factor's guesses feed, exactly as the password step of an MFA login does not.
func (c *KeyorixCore) verifyCurrentPassword(ctx context.Context, user *models.User, password string) error {
	if c.loginLocked(user) {
		_ = kdfmeter.CompareHashAndPassword(*dummyBcryptHash.Load(), []byte(password))
		return fmt.Errorf("%w: account temporarily locked due to repeated failed logins", ErrIncorrectCurrentPassword)
	}
	if err := kdfmeter.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		c.recordFailedLogin(ctx, user)
		return fmt.Errorf("%w: current password is incorrect", ErrIncorrectCurrentPassword)
	}
	if err := c.recheckLockAfterCredentialMatched(ctx, user, true); err != nil {
		return fmt.Errorf("%w: %w", ErrIncorrectCurrentPassword, err)
	}
	return nil
}

// ChangePassword verifies the caller's current password and sets a new one. In the
// same transaction it drops the caller's other sessions (keeping the one identified
// by keepSessionToken) so a credential change invalidates other devices; if that
// purge fails the change is refused and the old password stays valid. If the
// current session cannot be resolved from keepSessionToken (e.g. a PAT-authenticated
// request), all of the user's sessions are dropped. The auth.password_changed row
// is the last statement of that transaction (withAuditedMutation): an audit log
// that refuses it returns ErrMutationAuditUnavailable, the password stays
// unchanged and no session is ended (INV-CORE-security-mutation-audit-same-tx).
func (c *KeyorixCore) ChangePassword(ctx context.Context, userID uint, current, newPassword, keepSessionToken string) error {
	if userID == 0 {
		return validationErrorf("%s: %s", i18n.T("ErrorValidation", nil), "user ID is required")
	}

	user, err := c.storage.GetUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("%s: %w", i18n.T("ErrorUserNotFound", nil), err)
	}
	// Lockout-checked and counted like a login (AUTH-PW-BUDGET); see
	// verifyCurrentPassword.
	if err := c.verifyCurrentPassword(ctx, user, current); err != nil {
		return err
	}
	// Enforce policy + history after the current-password check so an attacker can't
	// probe the policy without already holding valid credentials (ADR-025).
	if err := c.validateNewPasswordAs(ctx, user, newPassword, true); err != nil {
		if errors.Is(err, ErrPasswordReused) {
			// The refusal tells the caller the candidate is one of the account's
			// PAST passwords, which a stolen session could use to test guesses
			// against the history for free. Charge it like a wrong current
			// password: the same per-account counter here, and the transport keeps
			// the per-IP slot (settleCredentialCheck). The candidate itself is
			// never logged or audited.
			c.recordFailedLogin(ctx, user)
			c.writeAuditEventFailed(ctx, "auth.password_reuse_refused", actorPtr(userID), nil, "",
				fmt.Sprintf("user %d submitted a candidate the history refused", userID))
		}
		return err
	}
	// Resolved before the change: the purge of the OTHER sessions commits with the
	// new password (applyNewPassword), so a thief holding a stolen session never
	// outlives a change reported as successful (R1.16).
	keepID, keepHash := c.resolveKeepSession(ctx, userID, keepSessionToken, "change_password")
	if err := c.applyNewPassword(ctx, user, newPassword, keepID, keepHash); err != nil {
		return err
	}
	// The change has committed. Reset the lockout as a delivered password login
	// does, but only where the password alone is full authentication: with a
	// second factor enrolled, a correct password plus a refused new password
	// must not wipe the count that factor's guesses feed (see
	// verifyCurrentPassword).
	if !user.MFAEnabled && !user.WebAuthnEnabled {
		besteffort.Run(ctx, "account.ChangePassword.clearLoginFailures", func() error { c.clearLoginFailures(ctx, user); return nil })
	}

	return nil
}

// SetTokenCacheInvalidator wires the HTTP auth-cache eviction function (by token hash)
// so core token-revocation paths can evict immediately. Called once at startup.
func (c *KeyorixCore) SetTokenCacheInvalidator(fn func(hash string)) {
	c.tokenCacheInvalidator = fn
}

// SetMachineTokenCacheFlusher wires the HTTP auth-cache's fail-closed, all-machine-tokens
// eviction function. Called once at startup, alongside SetTokenCacheInvalidator.
func (c *KeyorixCore) SetMachineTokenCacheFlusher(fn func()) {
	c.machineTokenCacheFlusher = fn
}

// SetTokenCacheClearer wires the HTTP auth-cache's delete-only-if-cached eviction
// function (middleware.ClearTokenCacheIfCached), for a core path that must clear a
// STALE existing cache entry without ever creating a new negative one for a
// never-cached credential. Called once at startup, alongside SetTokenCacheInvalidator.
func (c *KeyorixCore) SetTokenCacheClearer(fn func(hash string)) {
	c.tokenCacheClearer = fn
}

// invalidateTokenCache evicts the given token hashes from the auth cache when an
// invalidator is wired (a no-op otherwise — e.g. tests, where the cache doesn't exist).
func (c *KeyorixCore) invalidateTokenCache(hashes ...string) {
	if c.tokenCacheInvalidator == nil {
		return
	}
	for _, h := range hashes {
		if h != "" {
			c.tokenCacheInvalidator(h)
		}
	}
}

// clearCachedTokens deletes the given token hashes from the auth cache ONLY where an
// entry already exists (see tokenCacheClearer) — a no-op when the clearer is unwired
// (tests, remote mode), same as invalidateTokenCache.
func (c *KeyorixCore) clearCachedTokens(hashes ...string) {
	if c.tokenCacheClearer == nil {
		return
	}
	for _, h := range hashes {
		if h != "" {
			c.tokenCacheClearer(h)
		}
	}
}

// evictUserSessionCache evicts every one of the user's active sessions from the HTTP
// auth cache WITHOUT deleting the sessions themselves — unlike
// deleteSessionsForUserAndEvict, the user stays logged in. Used after a permission
// change (e.g. role removal) where the goal is only to force the NEXT request to
// re-resolve the user's permissions from storage instead of serving a stale,
// positively-cached authorization decision for up to validTokenTTL.
//
// Uses clearCachedTokens (delete-ONLY-if-already-cached), not invalidateTokenCache:
// the credential itself is still perfectly valid here — only its PRIVILEGES may have
// changed — so writing a new negative tombstone would be wrong, not just unnecessary.
// Found live by FuzzAuthCacheDifferential (G5, #2402): RemoveUserRole's own call to
// this function (via removeUserRoleUnguarded) could tombstone a session token that
// had NEVER been used/cached yet (e.g. login immediately followed by a role
// grant+removal, before the session's first authenticated request) — the next request
// hit the tombstone and got 401 from the cache while a cache-bypassed, fresh check of
// the SAME token got 403 (valid session, but the downstream authorization check
// denied for an unrelated reason). Same bug class PR #2206 fixed for setAccountState's
// own "becoming active" branch, reached through a different call site: any
// credential-lifecycle helper that only needs to force re-resolution (not revoke
// outright) must never use the tombstone-writing primitive.
//
// Every caller of this function calls it AFTER its own primary operation has
// already committed — the same "best-effort helper, primary effect already
// succeeded" shape emitAudit protects against (service.go). Found live by
// FuzzStorageFaultOperations during the break-glass revoke atomicity fix's own
// validation burst (docs/findings/2026-09-23-FINDING-breakglass-revoke-half-commit.md):
// a panic here, previously unrecovered, propagated past an ALREADY-COMMITTED
// role removal + activation-revoke, and (worse) past the point where the
// caller's own post-commit audit event gets written, reporting the whole
// operation as a failure while the state had, in fact, already changed —
// oracle (a). The recover here is this function's OWN choke point, closing it
// for the role-removal call sites in rbac_management.go too, not just the one
// the fuzzer happened to reach it through.
func (c *KeyorixCore) evictUserSessionCache(ctx context.Context, userID uint) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("SECURITY: evictUserSessionCache panicked for user %d (best-effort, primary operation already succeeded): %v", userID, panicText(r))
		}
	}()
	// A listing failure (after one retry) evicts every cache entry of the user instead
	// and is logged and audited: see session_eviction.go. Some callers hold a named lock
	// here; the audit write on that failure path is a single non-waiting best-effort
	// append, not an owed row.
	c.evictSessionsAndAudit(ctx, userID, c.listSessionHashesForEviction(ctx, userID), evictClearNarrowing, "evictUserSessionCache")
}

// EventSessionRevocationPanicked audits a panic recovered inside
// deleteSessionsForUserAndEvict. Its one remaining caller
// (EndSetupSessionIfComplete, account_setup.go) runs it after the setup steps
// have committed; the MFA, WebAuthn and SCIM paths that discarded its error
// now purge inside their own transaction instead (PURGE-TX-NOV-1,
// session_purge_tx.go) -- the same "best-effort helper, primary
// effect already succeeded" shape evictUserSessionCache above and
// revokeProjectDynamicSecretLeases (catalog.go, #2325) already recover from.
// A panic here is security-relevant in a way a returned error is not: some of
// the user's sessions may be left un-revoked with no signal anywhere else
// that this happened, so it is both logged loudly and audited under the
// affected user's ID, not just swallowed.
const EventSessionRevocationPanicked = "auth.session_revocation_panicked" // #nosec G101 -- audit event type, not a credential

// EventSessionRevocationFailed audits deleteSessionsForUserAndEvict's own
// storage.DeleteSessionsForUserExcept call returning a plain (non-panic) error.
// #2835: previously this was indistinguishable from success to every caller --
// its post-commit callers discarded the returned error, because, same as
// EventSessionRevocationPanicked's own rationale, the primary operation had
// already committed by the time this ran. A failed purge here means
// sessions that should have been revoked are left live with no signal anywhere else
// that happened, so — like the panic case — it is audited under the affected user's
// ID rather than only swallowed.
const EventSessionRevocationFailed = "auth.session_revocation_failed" // #nosec G101 -- audit event type, not a credential

// EventKeepSessionLookupFailed audits resolveKeepSession falling back to purging
// EVERY session (including the caller's own) because keepSessionToken was supplied
// but could not be resolved. #2835: ChangePassword, ActivateMFA, and DisableMFA all
// spare the calling session from their post-change session purge by resolving
// keepSessionToken via storage.GetSession; a storage-layer failure on that one
// lookup previously widened the purge silently -- the caller saw an unexplained
// logout with nothing in the audit trail distinguishing it from "no session to
// spare" (keepSessionToken == ""). The widened purge itself is NOT a bug -- it is
// the correct fail-closed fallback (we cannot prove which session is the caller's,
// so revoking all of them is safer than guessing) -- only its silence was.
const EventKeepSessionLookupFailed = "auth.keep_session_lookup_failed" // #nosec G101 -- audit event type, not a credential

// resolveKeepSession resolves keepSessionToken (when supplied) to the session ID and
// stored hash deleteSessionsForUserAndEvict should spare from its post-change purge.
// reason identifies the calling operation ("change_password", "activate_mfa",
// "disable_mfa") for the audit trail. If keepSessionToken is empty, there is no
// session to spare and this returns (0, "") -- a full purge -- exactly as before.
//
// #2835: if keepSessionToken is supplied but storage.GetSession fails, the purge
// still widens to include the caller's own session (keepID stays 0) -- that
// fallback is deliberately unchanged, see EventKeepSessionLookupFailed. What
// changes is that the widening is no longer silent.
func (c *KeyorixCore) resolveKeepSession(ctx context.Context, userID uint, keepSessionToken, reason string) (keepID uint, keepHash string) {
	if keepSessionToken == "" {
		return 0, ""
	}
	s, serr := c.getKeepSession(ctx, keepSessionToken)
	if serr != nil {
		log.Printf("SECURITY: %s: could not resolve the caller's own session (%v) -- purging ALL sessions for user %d instead of sparing the caller's", reason, serr, userID)
		c.writeAuditEventFailedFull(ctx, EventKeepSessionLookupFailed, &userID, nil, nil, "",
			fmt.Sprintf("%s: the caller's own session could not be resolved, so the session purge included it too instead of sparing it", reason))
		return 0, ""
	}
	return s.ID, s.SessionToken
}

// getKeepSession is resolveKeepSession's lookup with a panic turned into an
// error, so it takes the same fail-closed full-purge fallback. Every caller runs
// it AFTER its change has committed (#2844 sweep, mfa/activate
// GetSession#1/panic): an escaping panic reported the committed MFA activation
// as failed AND skipped the session purge that must follow it, leaving every
// other session live after a security-factor change.
func (c *KeyorixCore) getKeepSession(ctx context.Context, token string) (s *models.Session, err error) {
	defer func() {
		if r := recover(); r != nil {
			s, err = nil, fmt.Errorf("session lookup panicked: %v", panicText(r))
		}
	}()
	return c.storage.GetSession(ctx, token)
}

// deleteSessionsForUserAndEvict deletes all of the user's sessions except keepID and
// evicts the deleted sessions from the HTTP auth cache, so a revoked session stops
// authenticating on the very NEXT request rather than lingering for the positive-cache
// TTL. The stored session_token IS the SHA-256 cache key. keepHash (the kept session's
// stored hash, or "") is never evicted, so the caller's own session is not disturbed.
// Best-effort: the session deletion is the durable control; eviction is the immediacy.
//
// A panic anywhere in this function (listing hashes, the delete itself, or the
// cache-eviction loop) is recovered rather than left to propagate: see
// EventSessionRevocationPanicked's doc comment for why every call site needs this.
func (c *KeyorixCore) deleteSessionsForUserAndEvict(ctx context.Context, userID, keepID uint, keepHash string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			c.writeAuditEventFailedFull(ctx, EventSessionRevocationPanicked, &userID, nil, nil, "",
				fmt.Sprintf("panic revoking sessions for user %d — sessions may not have been fully revoked, review manually", userID))
			log.Printf("SECURITY: deleteSessionsForUserAndEvict panicked for user %d (best-effort, primary operation already succeeded): %v\n%s", userID, panicText(r), debug.Stack())
			err = nil
		}
	}()
	ev := c.listSessionHashesForEviction(ctx, userID)
	err = c.storage.DeleteSessionsForUserExcept(ctx, userID, keepID)
	if err != nil {
		log.Printf("SECURITY: deleteSessionsForUserAndEvict failed to purge sessions for user %d (best-effort, primary operation already succeeded): %v", userID, err)
		c.writeAuditEventFailedFull(ctx, EventSessionRevocationFailed, &userID, nil, nil, "",
			fmt.Sprintf("failed to purge sessions for user %d — sessions may not have been fully revoked, review manually", userID))
	}
	if ev.ListErr != nil {
		// Without the hash list the kept session cannot be told apart, so the fallback
		// evicts it too: it re-validates once on its next request and stays logged in.
		c.evictSessionsAndAudit(ctx, userID, ev, evictTombstone, "deleteSessionsForUserAndEvict")
		return err
	}
	for _, h := range ev.Hashes {
		if h != "" && h != keepHash {
			c.invalidateTokenCache(h)
		}
	}
	return err
}

// validateNewPassword checks a candidate password against the configured policy and
// the password-history rule, without mutating anything. Split from applyNewPassword
// so callers (e.g. the setup-token consume flow) can reject a weak password BEFORE
// spending a single-use token, rather than burning the link on a policy failure.
//
// It is for callers that have NOT verified the account's current password (the
// setup/reset link holder): a candidate equal to the current password or found in the
// history gets the same generic refusal, so the answer discloses neither. ChangePassword
// verified the current password first and uses validateNewPasswordAs(..., true).
func (c *KeyorixCore) validateNewPassword(ctx context.Context, user *models.User, newPassword string) error {
	return c.validateNewPasswordAs(ctx, user, newPassword, false)
}

// validateNewPasswordAs is validateNewPassword with currentVerified stating whether the
// caller has just proven it knows the current password. Only then may the refusal name
// "must differ from the current password": for any other caller that wording would
// confirm a guess at the current password for free.
func (c *KeyorixCore) validateNewPasswordAs(ctx context.Context, user *models.User, newPassword string, currentVerified bool) error {
	if refusal := c.refuseUnmetRules(newPassword, user); refusal != nil {
		return refusal
	}
	// Stateful history rule: forbid reuse of the last N passwords (ADR-025).
	if c.passwordHistoryEnabled() {
		if kdfmeter.CompareHashAndPassword([]byte(user.PasswordHash), []byte(newPassword)) == nil {
			if currentVerified {
				// The caller already knows the current password (ChangePassword verified
				// it first), so naming it discloses nothing and costs nothing.
				return policyRefusal{msg: i18n.T("ErrorValidation", nil) + ": new password must differ from the current password"}
			}
			return newHistoryRefusal()
		}
		// A PAST password is account history the caller may not know: the wording
		// stays generic and ChangePassword charges the attempt (ErrPasswordReused).
		if c.passwordInHistory(ctx, user, newPassword) {
			return newHistoryRefusal()
		}
	}
	return nil
}

// refuseUnmetRules is the policy half of every new-password check (change, setup
// consume, user create, bootstrap): nil when newPassword meets the configured
// rules, else a policyRefusal (ErrPasswordPolicy) naming each broken rule. user
// supplies the personal-info context and may be nil. The text is assembled from the
// policy's fixed wording for each broken rule. It is never built from, or wrapping,
// an error returned by a check that was handed the candidate: the text must not be
// derivable from the password.
func (c *KeyorixCore) refuseUnmetRules(newPassword string, user *models.User) error {
	if unmet := c.passwordPolicy.Unmet(newPassword, user); len(unmet) > 0 {
		return policyRefusal{msg: i18n.T("ErrorValidation", nil) + ": password must " + c.passwordPolicy.DescribeAll(unmet)}
	}
	return nil
}

// PolicyRefusalMessage returns the fixed, caller-facing text of a refused new
// password (ErrPasswordPolicy). The HTTP layer shows it and logs a fixed line instead
// of the error, so no log call receives a value that came out of a password check.
func PolicyRefusalMessage(err error) (string, bool) {
	var r interface{ RefusalMessage() string }
	if errors.As(err, &r) {
		return r.RefusalMessage(), true
	}
	return "", false
}

func newHistoryRefusal() error {
	return historyRefusal{policyRefusal{msg: i18n.T("ErrorValidation", nil) + ": this password cannot be used; choose a different password"}}
}

// historyRefusal is a policyRefusal that also matches ErrPasswordReused.
type historyRefusal struct{ policyRefusal }

func (e historyRefusal) Is(target error) bool {
	return target == ErrPasswordReused || e.policyRefusal.Is(target)
}

// policyRefusal is the refusal of a new password. Its text (msg) is fixed wording
// naming the rule, shown to the caller who needs it to pick another password; it
// matches ErrPasswordPolicy so the HTTP layer can tell it from an internal failure
// without comparing strings. It wraps no other error on purpose: see
// validateNewPasswordAs.
type policyRefusal struct{ msg string }

func (e policyRefusal) Error() string { return e.msg }

// RefusalMessage is the caller-facing text; see PolicyRefusalMessage.
func (e policyRefusal) RefusalMessage() string { return e.msg }
func (e policyRefusal) Is(target error) bool {
	// A refused new password is also a field-validation refusal: a transport that
	// classifies by ErrValidation answers it 400 / InvalidArgument without knowing
	// the password-policy sentinel.
	return target == ErrPasswordPolicy || target == ErrValidation
}

// settlePasswordWriteState is the account_state half of a password write
// (applyNewPassword and the setup-link consume), run inside that write's
// transaction. readState is the state the caller read before the transaction;
// the write moves it to clearRestrictionOnPasswordChange(readState) through the
// conditional SetAccountStateIfMatches. The conditional write is issued even when
// the state does not change (from = to, the raw value kept, so a legacy "" is not
// rewritten): it is what notices a state that moved after the read.
//
// On a mismatch (a SuspendUser or any other writer committed after the read) the
// row is re-read under the row lock and the decision is taken again from what is
// there: a login-blocked state refuses the whole password write with
// ErrUserAccountStateConflict, so the transaction rolls back; any other state is
// moved by the same rule. A committed restricting decision is never undone by a
// password write that started before it (D-1, C12). Returns the normalized state
// the account is in when the transaction commits.
func settlePasswordWriteState(ctx context.Context, tx storage.Storage, userID uint, readState string, now time.Time) (string, error) {
	from := readState
	for attempt := 0; ; attempt++ {
		to := clearRestrictionOnPasswordChange(from)
		if to == NormalizeAccountState(from) {
			to = from
		}
		ok, err := tx.SetAccountStateIfMatches(ctx, userID, from, to, now)
		if err != nil {
			return "", err
		}
		if ok {
			return NormalizeAccountState(to), nil
		}
		if attempt > 0 {
			// Moved again although the row lock was held: refuse, never guess.
			return "", fmt.Errorf("user %d: %w", userID, ErrUserAccountStateConflict)
		}
		locked, err := tx.LockUserForUpdate(ctx, userID)
		if err != nil {
			return "", err
		}
		if AccountLoginBlocked(userID, locked.AccountState) {
			return "", fmt.Errorf("user %d: account became %s during the password write: %w",
				userID, NormalizeAccountState(locked.AccountState), ErrUserAccountStateConflict)
		}
		from = locked.AccountState
	}
}

// applyNewPassword hashes newPassword, stamps it on the user (clearing a restricted
// account state back to active per ADR-025), persists the user, and records the hash
// in history. It assumes the password has already passed validateNewPassword. Shared
// by ChangePassword and the setup-token consume flow so password handling is uniform.
//
// #484: persists via the narrow SetPasswordHash and the conditional
// SetAccountStateIfMatches (settlePasswordWriteState) rather than the generic
// UpdateUser. Both writes run inside one transaction so a partial application (hash
// persisted but the state clear lost, or vice versa) can't happen. An account
// suspended or deprovisioned after user was read refuses the change
// (ErrUserAccountStateConflict): nothing is written, the suspension stands.
//
// R1.16 (AUDIT-DISCLOSURE-NOV-1): the user's other sessions (all but keepID) are
// deleted in that same transaction. The purge used to run after the commit and only
// log its failure, so a stolen session survived a change reported as successful. A
// failed purge now rolls the change back: the caller is told it failed and the old
// password stays valid. Only the auth-cache eviction (keepHash is never evicted)
// runs after the commit; it is the immediacy, the delete is the control.
func (c *KeyorixCore) applyNewPassword(ctx context.Context, user *models.User, newPassword string, keepID uint, keepHash string) error {
	hash, err := kdfmeter.GenerateFromPassword([]byte(newPassword), int(bcryptCost.Load()))
	if err != nil {
		return fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err)
	}
	now := c.now()
	var newState string
	var ev sessionEvictions
	err = c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		if err := tx.SetPasswordHash(ctx, user.ID, string(hash), now); err != nil {
			return err
		}
		// Conditional on the state read before the transaction: a suspension that
		// committed since refuses the change instead of being overwritten (C12).
		var serr error
		if newState, serr = settlePasswordWriteState(ctx, tx, user.ID, user.AccountState, now); serr != nil {
			return serr
		}
		// Listed in a savepoint before the delete (a failed listing is carried out
		// in ev and handled after the commit, never fails the change).
		ev = listSessionHashesInTx(ctx, tx, user.ID)
		if err := tx.DeleteSessionsForUserExcept(ctx, user.ID, keepID); err != nil {
			return err
		}
		// Last statement of the transaction (mutation_audit_tx.go): a refused
		// row rolls back the password, the state change and the session purge.
		c.writeAuditEventFullOn(ctx, tgt, "auth.password_changed", actorPtr(user.ID), nil, nil, "",
			fmt.Sprintf("user %d changed their own password", user.ID))
		return nil
	})
	if errors.Is(err, ErrUserAccountStateConflict) {
		return err
	}
	if _, lost := errors.AsType[*errAuditCommitUnacknowledged](err); lost {
		// The transaction asked to commit and then failed: the change may have
		// landed. Read it back. A landed change is delivered: its held audit rows
		// are forwarded and the steps below run (session eviction, PAT revocation).
		// Otherwise the outcome stays unknown: the retryable 503 of
		// commitOutcomeUnknown, which does not claim nothing changed, and the rows
		// stay unforwarded (a rolled-back row must not reach the off-box mirror).
		// The revocations still run, fail-closed (revokeOnUnknownPasswordChange).
		if !c.passwordHashLanded(ctx, user.ID, string(hash)) {
			c.revokeOnUnknownPasswordChange(ctx, user.ID, ev, keepHash)
			return commitOutcomeUnknown(err)
		}
		c.flushDeliveredAudit(err)
	} else if err != nil {
		return fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err)
	}
	// Committed. evictSessionsAndAudit recovers its own panic.
	ev.Hashes = slices.DeleteFunc(ev.Hashes, func(h string) bool { return h == keepHash })
	c.evictSessionsAndAudit(ctx, user.ID, ev, evictTombstone, "change_password")
	user.PasswordHash = string(hash)
	user.PasswordChangedAt = &now
	user.AccountState = newState
	user.UpdatedAt = now

	// Record the new hash in history and prune to the configured depth.
	// Best-effort: the password change itself has already succeeded. Through
	// besteffort.Run, not a bare `_ =`: a PANIC here used to escape, report the
	// committed password change as a 500, and skip the PAT and session
	// revocation below entirely (FuzzStorageFaultOperations: change-password,
	// PrunePasswordHistory#1/panic, oracle (a), [PasswordHistory]).
	if c.passwordPolicy.HistoryCount > 0 {
		besteffort.Run(ctx, "account.ChangePassword.AddPasswordHistory", func() error {
			return c.storage.AddPasswordHistory(ctx, user.ID, string(hash), now)
		})
		besteffort.Run(ctx, "account.ChangePassword.PrunePasswordHistory", func() error {
			return c.storage.PrunePasswordHistory(ctx, user.ID, c.passwordPolicy.HistoryCount)
		})
	}

	// Revoke the user's PATs too. A credential change must invalidate EVERY bearer class,
	// not just sessions — otherwise a thief who minted a (possibly non-expiring) PAT from a
	// stolen session survives the victim's reset. The password change itself has already
	// succeeded (unlike the hash/state pair above, this is not rolled back on failure —
	// the user must not be told their new password didn't take just because PAT cleanup
	// failed) but a failure here is loud, not silently swallowed: an old, un-revoked PAT
	// surviving a compromise-driven password reset is exactly the attack this step exists
	// to close, so it must be visible for operator follow-up, not indistinguishable from
	// "nothing to revoke."
	hashes, herr := c.revokePATsAfterPasswordChange(ctx, user.ID)
	if herr != nil {
		uid := user.ID
		log.Printf("SECURITY: password changed for user %d, but revoking their personal access tokens failed: %v", user.ID, herr)
		c.writeAuditEventFailed(ctx, EventPasswordChangePATRevokeFailed, &uid, nil, "",
			fmt.Sprintf("password changed for user %d, but FAILED to revoke their personal access tokens — any PAT minted from a compromised session remains live, investigate immediately", user.ID))
	} else {
		c.invalidateTokenCache(hashes...)
	}
	return nil
}

// passwordHashLanded reports whether userID's stored password hash is hash, the
// one applyNewPassword just wrote (a fresh salt, so no other write produces it):
// the read-back of a password change whose commit acknowledgement was lost. A
// failed read, or a panic in it, is "not known to have landed".
func (c *KeyorixCore) passwordHashLanded(ctx context.Context, userID uint, hash string) (landed bool) {
	defer func() {
		if r := recover(); r != nil {
			landed = false
		}
	}()
	u, err := c.storage.GetUser(ctx, userID)
	return err == nil && u != nil && u.PasswordHash == hash
}

// revokeOnUnknownPasswordChange is the revocation of a password change whose
// outcome is unknown (commit acknowledgement lost, read-back failed). If the change
// landed, its session purge committed with it but the PATs and every auth-cache
// entry are still live, and a PAT minted from a stolen session would outlive a
// compromise-driven change. So it revokes as if the change landed: the other
// sessions listed in the transaction are evicted from the auth cache, and every PAT
// of the user is revoked in its own transaction with an owed
// user.credentials_revoked row, then evicted. If the change did not land this
// costs the user a re-login, never a leak. A failed revocation is loud (SECURITY
// log, EventPasswordChangePATRevokeFailed) and evicts the user's whole auth cache.
// It never fails the caller, which answers the 503 either way.
func (c *KeyorixCore) revokeOnUnknownPasswordChange(ctx context.Context, userID uint, ev sessionEvictions, keepHash string) {
	ev.Hashes = slices.DeleteFunc(ev.Hashes, func(h string) bool { return h == keepHash })
	c.evictSessionsAndAudit(ctx, userID, ev, evictTombstone, "change_password_outcome_unknown")
	hashes, settle, err := c.revokePATsOwed(ctx, userID,
		fmt.Sprintf("revoked all personal access tokens of user %d: their password change was not confirmed by the database (outcome unknown), revoked fail-closed", userID))
	if err != nil {
		uid := userID
		swept := c.evictUserTokenCache(userID)
		log.Printf("SECURITY: password change for user %d has an unknown outcome, and revoking their personal access tokens failed (per-user auth-cache eviction ran: %t): %v", userID, swept, err)
		c.writeAuditEventFailed(ctx, EventPasswordChangePATRevokeFailed, &uid, nil, "",
			fmt.Sprintf("password change for user %d has an unknown outcome (it may have landed), and revoking their personal access tokens FAILED — any PAT minted from a compromised session may remain live, investigate immediately", userID))
		return
	}
	c.invalidateTokenCache(hashes...)
	settle()
}

// revokePATsOwed revokes every PAT of userID in one transaction that owes the
// user.credentials_revoked row (runOwedAuditMutation), with a panic turned into an
// error. settle appends the owed row; call it after the cache eviction.
func (c *KeyorixCore) revokePATsOwed(ctx context.Context, userID uint, description string) (hashes []string, settle func(), err error) {
	defer func() {
		if r := recover(); r != nil {
			hashes, settle, err = nil, nil, fmt.Errorf("PAT revocation panicked: %v", panicText(r))
		}
	}()
	settle, err = c.runOwedAuditMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		var rerr error
		if hashes, rerr = tx.RevokeAllPersonalAccessTokensForUser(ctx, userID); rerr != nil {
			return rerr
		}
		c.writeAuditEventFullOn(ctx, tgt, EventUserCredentialsRevoked, actorPtr(userID), nil, nil, "", description)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return hashes, settle, nil
}

// revokePATsAfterPasswordChange is RevokeAllPersonalAccessTokensForUser with a
// panic turned into an error, so it takes the same loud, audited branch: the
// password change has committed by now, and an escaping panic answered 500 over
// it (AUTH-2 sweep, change-password RevokeAllPersonalAccessTokensForUser#1/panic).
func (c *KeyorixCore) revokePATsAfterPasswordChange(ctx context.Context, userID uint) (hashes []string, err error) {
	defer func() {
		if r := recover(); r != nil {
			hashes, err = nil, fmt.Errorf("PAT revocation panicked: %v", panicText(r))
		}
	}()
	return c.storage.RevokeAllPersonalAccessTokensForUser(ctx, userID)
}

// EventPasswordChangePATRevokeFailed fires when applyNewPassword's PAT
// revocation fails after the password hash/state change already committed.
// #nosec G101 -- audit event type, not a credential
const EventPasswordChangePATRevokeFailed = "user.password_change_pat_revoke_failed"

// passwordReused reports whether newPassword matches the user's current password
// or any of the most recent HistoryCount stored hashes (ADR-025 history_count).
// Returns false when the history rule is disabled.
func (c *KeyorixCore) passwordReused(ctx context.Context, user *models.User, newPassword string) bool {
	if !c.passwordHistoryEnabled() {
		return false
	}
	if kdfmeter.CompareHashAndPassword([]byte(user.PasswordHash), []byte(newPassword)) == nil {
		return true
	}
	return c.passwordInHistory(ctx, user, newPassword)
}

func (c *KeyorixCore) passwordHistoryEnabled() bool { return c.passwordPolicy.HistoryCount > 0 }

// passwordInHistory reports whether newPassword matches one of the most recent
// HistoryCount stored hashes (not the current one). A lookup failure reports false.
func (c *KeyorixCore) passwordInHistory(ctx context.Context, user *models.User, newPassword string) bool {
	hashes, err := c.storage.RecentPasswordHashes(ctx, user.ID, c.passwordPolicy.HistoryCount)
	if err != nil {
		return false // best-effort: a history lookup failure must not block a change
	}
	for _, h := range hashes {
		if kdfmeter.CompareHashAndPassword([]byte(h), []byte(newPassword)) == nil {
			return true
		}
	}
	return false
}

// PasswordExpired reports whether the user's password has exceeded the policy's
// max age (ADR-025 max_age_days). Returns false when expiry is disabled. For
// legacy rows with no PasswordChangedAt, the account creation time is used.
func (c *KeyorixCore) PasswordExpired(user *models.User) bool {
	if user == nil || c.passwordPolicy.MaxAgeDays <= 0 {
		return false
	}
	set := user.PasswordChangedAt
	if set == nil {
		if user.CreatedAt.IsZero() {
			return false
		}
		set = &user.CreatedAt
	}
	maxAge := time.Duration(c.passwordPolicy.MaxAgeDays) * 24 * time.Hour
	return c.now().Sub(*set) > maxAge
}

// enforcePasswordExpiryGate transitions an active user to password_reset_required
// when the configured max_age_days policy has elapsed (ADR-025). Called at
// session-mint time so every subsequent API request is hard-gated by
// EnforceAccountSetup, not just the client-side soft flag in the login
// response.
//
// Only transitions active → password_reset_required; other states (already
// restricted, suspended, deprovisioned) are left unchanged. Fails closed: a
// storage error is returned so an expired password cannot bypass the gate due
// to a transient write failure.
//
// The SSO and SAML logins call it through enforceIdPLoginPasswordExpiryGate
// (sso.go), which skips an account whose credential lives at the IdP (#5325).
func (c *KeyorixCore) enforcePasswordExpiryGate(ctx context.Context, user *models.User) error {
	if !c.PasswordExpired(user) {
		return nil
	}
	if NormalizeAccountState(user.AccountState) != AccountActive {
		return nil
	}
	now := c.now()
	current, moved, err := c.setPasswordResetRequiredAfterMatch(ctx, user.ID, user.AccountState, now)
	if err != nil {
		return fmt.Errorf("failed to enforce password expiry: %w", err)
	}
	if moved {
		// The state moved after the login's snapshot (C12): nothing was written.
		// A login-blocked state denies this login through the caller's error
		// branch; any other state is not the gate's to change (it only acts on
		// active), and the snapshot is refreshed so the caller decides on it.
		user.AccountState = current
		if AccountLoginBlocked(user.ID, current) {
			return fmt.Errorf("failed to enforce password expiry: user %d: account became %s after the credential check: %w",
				user.ID, NormalizeAccountState(current), ErrUserAccountStateConflict)
		}
		return nil
	}
	user.AccountState = AccountPasswordResetRequired
	user.UpdatedAt = now
	return nil
}

// errExpiryGateStateMoved carries, out of the gate's transaction, the state a
// concurrent writer left: the conditional write matched nothing, so the
// transaction (and its owed audit row) must not commit.
type errExpiryGateStateMoved struct{ state string }

func (e errExpiryGateStateMoved) Error() string {
	return "account state moved since the login read it: " + e.state
}

// setPasswordResetRequiredAfterMatch is the gate's state write: the conditional
// SetAccountStateIfMatches from readState, the state of the login's snapshot. If
// the row no longer holds readState (a SuspendUser committed after the snapshot,
// C12) nothing is written and no audit row is owed; the state found is returned
// as current, with moved set, for the gate to decide on. Every
// caller runs the gate after the credential matched, so a PANIC in the write
// comes back as an error wrapping ErrLoginWritePanicked (#3557), and each login
// path denies it through the gate's existing post-verdict error branch: the
// wrong-credential response, the lockout counted as that path counts, the slot
// kept, auth.login_error. It used to reach the Recovery middleware instead: a
// 500 that a wrong credential never gets (it never reaches the gate).
//
// Commit-aware: if the state change landed before the panic the account is now
// password_reset_required, the state the gate exists to set, and the login is
// refused anyway.
//
// The transition restricts the account, an automatic narrowing (ADR-112 Amendment 9,
// rules 2 and 9): it is never blocked by the audit log, and its
// account.password_reset_required row (system actor) is owed from the same
// transaction (commitOwingAudit). It used to be written with no row at all
// (FIX-AUDIT-OUTAGE-NARROWING-1 G19).
func (c *KeyorixCore) setPasswordResetRequiredAfterMatch(ctx context.Context, userID uint, readState string, now time.Time) (current string, moved bool, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("SECURITY: password-expiry gate write for user %d panicked after the credential matched; "+
				"denying it as a post-verdict fault: %v\n%s", userID, panicText(r), debug.Stack())
			err = fmt.Errorf("%w: password-expiry state write for user %d: %v", ErrLoginWritePanicked, userID, panicText(r))
		}
	}()
	sysCtx := WithActorType(ctx, ActorTypeSystem)
	event := buildAuditEvent(sysCtx, "account.password_reset_required", &userID, nil, nil, "",
		fmt.Sprintf("%s account state set to %s (password expired: password policy max_age_days)",
			c.auditRef(ctx, c.storage, auditKindUser, userID), AccountPasswordResetRequired), "")
	err = c.commitOwingAudit(sysCtx, func(st storage.Storage) error {
		ok, werr := st.SetAccountStateIfMatches(ctx, userID, readState, AccountPasswordResetRequired, now)
		if werr != nil || ok {
			return werr
		}
		u, gerr := st.GetUser(ctx, userID)
		if gerr != nil {
			return gerr
		}
		return errExpiryGateStateMoved{state: u.AccountState}
	}, event)
	if m, ok := errors.AsType[errExpiryGateStateMoved](err); ok {
		return m.state, true, nil
	}
	return "", false, err
}

// CurrentSessionID returns the session ID backing a session token, or 0 if the
// token is not a session (e.g. a PAT) or no longer exists. Used to flag the
// "current" row in the active-sessions list.
func (c *KeyorixCore) CurrentSessionID(ctx context.Context, token string) uint {
	if token == "" {
		return 0
	}
	s, err := c.storage.GetSession(ctx, token)
	if err != nil {
		return 0
	}
	return s.ID
}

// ListOwnSessions returns the caller's active sessions.
func (c *KeyorixCore) ListOwnSessions(ctx context.Context, userID uint) ([]*models.Session, error) {
	if userID == 0 {
		return nil, validationErrorf("%s: %s", i18n.T("ErrorValidation", nil), "user ID is required")
	}
	return c.storage.ListSessionsByUser(ctx, userID)
}

// RevokeOwnSession deletes one of the caller's sessions after verifying ownership.
// A session that exists but belongs to another user is reported as not found, so a
// caller cannot probe for or revoke other users' session IDs.
// EventSessionRevoked is audited when a user revokes one of their OWN sessions
// (F3, audit-completeness campaign) — distinct from EventUserSessionsRevoked
// (account_sessions.go), which covers an admin force-logging-out another user.
const EventSessionRevoked = "session.revoked"

func (c *KeyorixCore) RevokeOwnSession(ctx context.Context, userID, sessionID uint) error {
	if userID == 0 || sessionID == 0 {
		return validationErrorf("%s: %s", i18n.T("ErrorValidation", nil), "user and session IDs are required")
	}
	notFound := fmt.Sprintf("%s: session not found", i18n.T("ErrorNotFound", nil))
	session, err := c.storage.GetSessionByID(ctx, sessionID)
	if err != nil {
		// A read FAULT is a retry answer, not proof the session is gone.
		return classifyReadErrorAs(err, ErrSessionNotFound, notFound)
	}
	if session.UserID != userID {
		return notFoundAs(ErrSessionNotFound, notFound)
	}
	// AUDIT-TX-3: a revocation: its row is owed from the delete's transaction and
	// appended after the eviction below, so the audit log never delays the logout.
	// ADR-135 D3: the user's MFA step-up grants end with the session, in the same
	// transaction.
	settle, err := c.runOwedAuditMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		if err := endSessionAndStepUpGrantsInTx(ctx, tx, userID, sessionID); err != nil {
			return err
		}
		c.writeAuditEventFullOn(ctx, tgt, EventSessionRevoked, actorPtr(userID), nil, nil, "",
			fmt.Sprintf("user %d revoked their own session %d and their MFA step-up grants were ended", userID, sessionID))
		return nil
	})
	if err != nil {
		return err
	}
	// Evict the revoked session from the auth cache so the device is logged out on its
	// next request, not after the positive-cache TTL. session_token is the cache key.
	c.invalidateTokenCache(session.SessionToken)
	settle()
	return nil
}
