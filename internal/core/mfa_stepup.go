// mfa_stepup.go — explicit MFA step-up verification for an already-authenticated
// user. Allows re-verifying a TOTP code (or recovery code) without going through
// re-login, creating an MFAStepUpGrant that satisfies the
// checkRestrictedMFAGate for reading "restricted" classified secrets.
package core

import (
	"context"
	"errors"
	"fmt"
	"log"
	"runtime/debug"
	"time"

	"github.com/keyorixhq/keyorix/internal/besteffort"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// VerifyMFAStepUp verifies a TOTP code (or recovery code) for an authenticated
// user and, on success, creates an MFAStepUpGrant that enables reading
// restricted secrets for the configured window (default 15 min).
// Mirrors the TOTP-path of VerifyMFACredentials: loadTOTPSecret +
// validateTOTPStep + MarkTOTPStepUsed for anti-replay, recovery-code fallback,
// and the same per-account lockout the login second factor feeds.
func (c *KeyorixCore) VerifyMFAStepUp(ctx context.Context, userID uint, code string) error {
	_, err := c.VerifyMFAStepUpForSession(ctx, userID, nil, code)
	return err
}

// VerifyMFAStepUpForSession is VerifyMFAStepUp for a caller authenticated by the
// session sessionID (nil for a PAT or machine principal). A verified TOTP code
// also stamps that one session SecondFactor=true (ADR-135 D2), in the grant's
// audited transaction; stamped reports it. A recovery code keeps its grant and
// stamps nothing. An impersonation or setup-only session is refused before any
// code is evaluated (ErrSessionCannotConfirmSecondFactor).
func (c *KeyorixCore) VerifyMFAStepUpForSession(ctx context.Context, userID uint, sessionID *uint, code string) (stamped bool, err error) {
	sess, err := c.checkSessionMayConfirm(ctx, userID, sessionID)
	if err != nil {
		return false, err
	}
	var stamp *sessionStamp
	if isTOTPShaped(code) {
		stamp = sess
	}
	if err := c.verifyMFAStepUp(ctx, userID, sessionID, stamp, code); err != nil {
		return false, err
	}
	if stamp == nil {
		return false, nil
	}
	c.evictStampedSession(stamp.tokenHash)
	return true, nil
}

// verifyMFAStepUp is the step-up itself. sessionID is the presenting session (nil
// for a PAT or machine principal); the grant's transaction requires it live and,
// when stamp is set, stamps it (createStepUpGrant).
func (c *KeyorixCore) verifyMFAStepUp(ctx context.Context, userID uint, sessionID *uint, stamp *sessionStamp, code string) error {
	user, err := c.storage.GetUser(ctx, userID)
	if err != nil {
		// Pre-verdict: no code has been evaluated, and the account is the caller's
		// own. A read fault is a retryable ErrStorageReadUnavailable (503), never
		// the "user not found" verdict (#3873, AUTH-ENDPOINT-OUTAGE-1).
		return classifyReadError(err, "user not found")
	}
	if !user.IsActive || AccountLoginBlocked(user.ID, user.AccountState) {
		return fmt.Errorf("account is not active")
	}
	if c.loginLocked(user) {
		return &reauthRejectedError{msg: "account temporarily locked due to repeated failed logins; try again later"}
	}
	if !user.MFAEnabled {
		return ErrNoSecondFactorEnrolled
	}

	// storageErr distinguishes a genuine storage-read/write failure from a
	// CONFIRMED negative result (wrong code / non-matching recovery code),
	// mirroring VerifyMFACredentials' own storageErr handling (#2548): a
	// resolution error here must not be indistinguishable from a legitimate
	// negative result, or it both wrongly reports "invalid code" and wrongly
	// counts toward the account lockout for a code that was never actually
	// checked. verifyMFAStepUpCode used to collapse both cases into a single
	// bool, which is exactly the bug #2548 fixed for the login path but never
	// reached here — this is that same sibling, found during the FIX-1 sweep.
	if isTOTPShaped(code) && totpFIPSEnforced() {
		// Pre-verdict, like a storage fault before any code was looked at:
		// not counted, the handler hands the slot back.
		c.auditTOTPUnavailable(ctx, userID, "stepup")
		return totpUnavailablePreVerdict()
	}
	verified, storageErr := c.verifyMFAStepUpCode(ctx, userID, code)
	if !verified {
		if storageErr != nil {
			c.auditMFAError(ctx, userID, "stepup", storageErr)
			// #2888 (#2740 option C extended to lockout bookkeeping): when the
			// code WAS confirmed correct and only a subsequent write (the
			// anti-replay mark) failed, verifyMFAStepUpCode does NOT wrap this
			// error with ErrMFAVerificationUnavailable (unlike the genuinely
			// pre-verdict case) -- that is exactly the signal used here to still
			// count it toward the lockout, same as a wrong code would be. A
			// correct guess must never be cheaper, lockout-wise, than a wrong one.
			verr := fmt.Errorf("%w: %s: %w", ErrMFAVerificationStorageFailure, i18n.T("ErrorRetrievalFailed", nil), storageErr)
			if !errors.Is(storageErr, ErrMFAVerificationUnavailable) {
				c.recordFailedLogin(ctx, user)
				// Counted like a wrong code, so the per-IP slot is kept too.
				return &reauthRejectedError{cause: verr}
			}
			return verr
		}
		c.auditMFAFailed(ctx, userID, "stepup")
		c.recordFailedLogin(ctx, user)
		return &reauthRejectedError{msg: "invalid code"}
	}

	// From here on the submitted code has been found CORRECT (and consumed). Every
	// failure now is post-verdict (ErrLoginPostVerdict), which the handler answers
	// byte-for-byte like a wrong code and never echoes (#2947): a different
	// message (the raw storage error, "unable to verify account lock state",
	// "failed to record MFA step-up") would confirm a correct guess and expose
	// storage detail. The real cause goes to the server log; the denial is
	// counted like a wrong code and audited mfa.error (#2894 review; the
	// stepup/CreateMFAStepUpGrant row of oracleAByDesignErrors lists that
	// AuditEvent).
	//
	// TOCTOU re-check only — the failure state is NOT cleared here (#2894): the
	// step-up grant below is still to be written, and a fault there denies the
	// step-up while leaving the counter at 0, making a CORRECT code the cheaper
	// probe than a wrong one. See LoginCompletion.
	if err := c.recheckLockAfterCredentialMatched(ctx, user, true); err != nil {
		if errors.Is(err, ErrLoginPostVerdict) {
			log.Printf("SECURITY: MFA step-up for user %d: code verified but the lockout re-check failed (reported to the caller as an invalid code): %v", userID, err)
			// Counted already; audited here, synchronously like the wrong-code
			// branch's mfa.failed, so an operator sees the fault (#2894 review).
			c.auditMFAError(ctx, userID, "stepup", err)
			return err
		}
		// The recheck found the account locked by a concurrent burst. Answer
		// exactly like a wrong code (#2894 review): a wrong code at this moment
		// gets "invalid code" too, and its recordFailedLogin is a no-op on a
		// locked account, so both cost the same and read the same.
		c.auditMFAFailed(ctx, userID, "stepup")
		return &reauthRejectedError{msg: "invalid code"}
	}

	grant := &models.MFAStepUpGrant{
		UserID:    userID,
		Purpose:   models.MFAStepUpPurposeRestrictedSecretRead,
		ExpiresAt: c.now().Add(c.mfaStepUpWindow()),
	}
	if err := c.createStepUpGrant(ctx, grant, sessionID, stamp); err != nil {
		log.Printf("SECURITY: MFA step-up for user %d: code verified but the grant could not be recorded (reported to the caller as an invalid code): %v", userID, err)
		// #2894: the code already verified, so count this post-verdict storage
		// fault exactly as a wrong code would be counted (recordFailedLogin above).
		perr := c.denyAfterCredentialMatched(ctx, user, fmt.Errorf("failed to record MFA step-up: %w", err))
		c.auditMFAError(ctx, userID, "stepup", perr)
		return perr
	}
	c.clearLoginFailures(ctx, user)
	return nil
}

// EventUndeliveredStepUpGrantRevoked records that a step-up grant was found
// live after the write that created it failed or panicked, and was consumed so
// the denied step-up leaves no elevation behind. #nosec G101 -- audit event type, not a credential
const EventUndeliveredStepUpGrantRevoked = "mfa.undelivered_stepup_grant_revoked"

// EventUndeliveredStepUpGrantUnresolved records that, after a step-up grant
// write failed, it could not be established that no grant from it is live.
// Loud on purpose, like EventUndeliveredSessionUnresolved. #nosec G101 -- audit event type, not a credential
const EventUndeliveredStepUpGrantUnresolved = "mfa.undelivered_stepup_grant_unresolved"

// createStepUpGrant writes grant for a step-up whose code has matched, and
// settles the write's commit before VerifyMFAStepUp denies a failure (#3277
// follow-up):
//   - the grant and its mfa.stepup_verified row commit together (#4718): a
//     refused row issues no grant and is denied like any other write fault;
//   - a PANIC comes back as an error wrapping ErrLoginWritePanicked, so the
//     caller denies it through the same post-verdict branch as the error
//     (the wrong-code answer, counted, mfa.error) instead of the Recovery 500,
//     which a wrong code can never get;
//   - on an error OR a panic the grant may still have landed (a lost
//     acknowledgement, a panic after the commit). A denied step-up must leave
//     no elevation behind, so revokeUndeliveredStepUpGrant consumes it;
//   - the presenting session sessionID, when set, must still be live in the same
//     transaction (bindStepUpGrantToSessionOn), so a logout or force-logout that
//     committed while the code was checked leaves no grant (ADR-135 D3); with
//     stamp it is stamped SecondFactor there with its
//     auth.session_second_factor_confirmed row (ADR-135 D2), so a refused row or a
//     failed stamp issues neither the grant nor the stamp; a stamp that landed
//     with a denied write is cleared again (clearUndeliveredStamp).
func (c *KeyorixCore) createStepUpGrant(ctx context.Context, grant *models.MFAStepUpGrant, sessionID *uint, stamp *sessionStamp) (err error) {
	// gorm stamps CreatedAt app-side; the margin covers the store truncating it.
	started := time.Now().Add(-time.Second)
	defer func() {
		if r := recover(); r != nil {
			log.Printf("SECURITY: MFA step-up grant write for user %d panicked after the code matched; "+
				"denying it as a post-verdict fault: %v\n%s", grant.UserID, panicText(r), debug.Stack())
			err = fmt.Errorf("%w: step-up grant write for user %d: %v", ErrLoginWritePanicked, grant.UserID, panicText(r))
		}
		if err != nil {
			c.revokeUndeliveredStepUpGrant(ctx, grant, started)
			c.clearUndeliveredStamp(ctx, grant.UserID, stamp, sessionFactorTOTP)
		}
	}()
	uid := grant.UserID
	return c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		if err := tx.CreateMFAStepUpGrant(ctx, grant); err != nil {
			return err
		}
		c.writeAuditEventFullOn(ctx, tgt, "mfa.stepup_verified", &uid, nil, nil, "",
			fmt.Sprintf("user %d completed MFA step-up for restricted secret access", uid))
		factor := ""
		if stamp != nil {
			factor = sessionFactorTOTP
		}
		return c.bindStepUpGrantToSessionOn(ctx, tx, tgt, uid, sessionID, factor)
	})
}

// refusedWriteUndoWait bounds a compensation that follows an ambiguous commit:
// the undo of a refused step-up write (the grant's consume, the stamp's clear,
// and the unresolved rows when those fail) and the other undos on undoContext.
const refusedWriteUndoWait = 10 * time.Second

// undoContext is the context a compensation after an ambiguous commit runs on:
// the request's values without its cancellation, bounded by
// refusedWriteUndoWait. A client that went away between the commit and its
// acknowledgement is exactly what cancels the request context; an undo on that
// context fails at its first statement and leaves what landed in place.
// audit_owed.go detaches its owed rows the same way. Used by the step-up undo
// (TestStepUpUndo_ClientGoneAfterCommitLeavesNoGrantOrStamp) and by
// revokeUndeliveredSession, revertFailedActivation, revertInvitationAcceptGrants
// and abandonInvitationAccept (TestCompensation_ClientGone*).
func undoContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), refusedWriteUndoWait)
}

// bindStepUpGrantToSessionOn ties a step-up grant just inserted on tx to the
// session that presented the factor (ADR-135 D3: a grant never outlives the logout
// of its session). Call it after the insert, inside the grant's transaction:
//   - sessionID nil (a PAT or machine principal): nothing to tie, nil;
//   - stampFactor set: stampSessionOn, whose conditional UPDATE matches only a live
//     session and row-locks it;
//   - otherwise (a recovery code, the passkey login's grant): LockLiveSession, FOR
//     SHARE on Postgres. Not both: a share lock upgraded by the stamp UPDATE would
//     let two step-ups of one session deadlock.
//
// Either way a logout or force-logout of the session, which deletes the session row
// before the grants, is serialized with this transaction: it committed first and
// the grant is refused here, or it waits for this commit and then deletes the
// grant. A refusal fails the transaction; the caller denies it like any grant write.
func (c *KeyorixCore) bindStepUpGrantToSessionOn(ctx context.Context, tx storage.Storage, tgt auditTarget, userID uint, sessionID *uint, stampFactor string) error {
	if sessionID == nil {
		return nil
	}
	if stampFactor != "" {
		return c.stampSessionOn(ctx, tx, tgt, userID, *sessionID, stampFactor)
	}
	live, err := tx.LockLiveSession(ctx, *sessionID, userID)
	if err != nil {
		return err
	}
	if !live {
		return fmt.Errorf("%w: session %d of user %d ended before the step-up grant was written", errStepUpSessionEnded, *sessionID, userID)
	}
	return nil
}

// errStepUpSessionEnded refuses a step-up grant whose presenting session was
// logged out, revoked or rotated away while the factor was checked.
var errStepUpSessionEnded = errors.New("the session that presented the second factor has ended")

// revokeUndeliveredStepUpGrant consumes the user's live restricted-secret-read
// grants (the only purpose VerifyMFAStepUp writes) when one of them is the
// grant this failed write created: it carries
// the ID the store assigned to grant, or it was created after the write
// started. There is no delete-by-ID, so ConsumeMFAStepUpGrant also ends any
// older live grant of the same purpose; that only happens when ours landed,
// and it fails closed (the user steps up again). A grant from an earlier,
// delivered step-up is left alone when nothing of ours landed. Runs on
// undoContext. Best-effort and panic-safe: the step-up is already being denied. The consume is a
// revocation, so its row is owed (#4718, withOwedAuditMutation): the audit log
// never keeps the undelivered grant live.
func (c *KeyorixCore) revokeUndeliveredStepUpGrant(ctx context.Context, grant *models.MFAStepUpGrant, started time.Time) {
	ctx, cancel := undoContext(ctx)
	defer cancel()
	uid := grant.UserID
	besteffort.Run(ctx, "core.revokeUndeliveredStepUpGrant", func() error {
		// Pinned to the one purpose VerifyMFAStepUp writes: this must never
		// reach (and consume) a reauth grant.
		live, err := c.storage.GetActiveMFAStepUpGrant(ctx, grant.UserID, models.MFAStepUpPurposeRestrictedSecretRead, c.authEffectiveNow())
		if err != nil {
			log.Printf("SECURITY: the MFA step-up grant write for user %d failed, and whether it landed could not be checked: %v", grant.UserID, err)
			c.writeAuditEventFailed(ctx, EventUndeliveredStepUpGrantUnresolved, &uid, nil, "",
				fmt.Sprintf("the MFA step-up grant write for user %d failed, and whether it landed could not be checked; a live grant the step-up was denied may exist", grant.UserID))
			return err
		}
		if live == nil || (grant.ID == 0 && live.CreatedAt.Before(started)) {
			return nil
		}
		if err := c.withOwedAuditMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
			if _, err := tx.ConsumeMFAStepUpGrant(ctx, grant.UserID, models.MFAStepUpPurposeRestrictedSecretRead, c.authEffectiveNow()); err != nil {
				return err
			}
			c.writeAuditEventFullOn(ctx, tgt, EventUndeliveredStepUpGrantRevoked, &uid, nil, nil, "",
				fmt.Sprintf("the MFA step-up grant write for user %d failed after its grant %d landed; the undelivered grant was consumed", grant.UserID, live.ID))
			return nil
		}); err != nil {
			log.Printf("SECURITY: the MFA step-up grant write for user %d failed after its grant %d landed, and consuming it failed: %v", grant.UserID, live.ID, err)
			c.writeAuditEventFailed(ctx, EventUndeliveredStepUpGrantUnresolved, &uid, nil, "",
				fmt.Sprintf("the MFA step-up grant write for user %d failed after its grant %d landed, and consuming it failed; the grant is live although the step-up was denied", grant.UserID, live.ID))
			return err
		}
		return nil
	})
}

// revokeUndeliveredReauthGrant is revokeUndeliveredStepUpGrant for a refused
// passkey re-authentication (createReauthGrant), pinned to
// models.MFAStepUpPurposeReauth. It consumes only the grant this attempt
// created, never an earlier one: a reauth grant is the proof requireReauth
// consumes for the next sensitive action, and ending a delivered one would
// refuse an action the user did re-authenticate for. This attempt's grant is
// told apart by the ID the store assigned at the INSERT (set before the commit,
// so known whenever the grant landed); when no ID came back, by its created_at
// at or after started, which also takes a grant of a concurrent
// re-authentication that committed in between (fail closed: that user
// re-authenticates again). Runs on undoContext. Best-effort and panic-safe; the consume is a
// revocation, so its row is owed (#4718), and a failed check or consume
// leaves an unresolved row instead.
func (c *KeyorixCore) revokeUndeliveredReauthGrant(ctx context.Context, grant *models.MFAStepUpGrant, started time.Time) {
	ctx, cancel := undoContext(ctx)
	defer cancel()
	uid := grant.UserID
	unresolved := func(what string, err error) error {
		log.Printf("SECURITY: the passkey re-authentication grant write for user %d failed, and a grant it may have left %s: %v", uid, what, err)
		c.writeAuditEventFailed(ctx, EventUndeliveredStepUpGrantUnresolved, &uid, nil, "",
			fmt.Sprintf("the MFA step-up grant write (purpose=reauth) for user %d failed, and a grant it may have left %s; a live reauth grant the re-authentication was denied may exist", uid, what))
		return err
	}
	besteffort.Run(ctx, "core.revokeUndeliveredReauthGrant", func() (rerr error) {
		defer func() {
			if r := recover(); r != nil {
				rerr = unresolved("could not be ended (the undo panicked)", fmt.Errorf("panic: %s", panicText(r)))
			}
		}()
		var consumed []uint
		if err := c.withOwedAuditMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
			ids, err := tx.ConsumeUndeliveredMFAStepUpGrants(ctx, uid, models.MFAStepUpPurposeReauth, grant.ID, started, c.authEffectiveNow())
			if err != nil {
				return err
			}
			consumed = ids
			if len(ids) > 0 {
				c.writeAuditEventFullOn(ctx, tgt, EventUndeliveredStepUpGrantRevoked, &uid, nil, nil, "",
					fmt.Sprintf("the MFA step-up grant write (purpose=reauth) for user %d failed after its grant %v landed; the undelivered grant was consumed", uid, ids))
			}
			return nil
		}); err != nil {
			return unresolved("could not be ended", err)
		}
		if len(consumed) > 0 {
			log.Printf("SECURITY: the passkey re-authentication grant write for user %d failed after grant(s) %v landed; consumed", uid, consumed)
		}
		return nil
	})
}

// atomicity: consume-first by design (Session O, O4) — the TOTP step (or
// recovery code) is consumed BEFORE VerifyMFAStepUp creates the
// MFAStepUpGrant. A later grant-creation failure must not un-consume it:
// verified by TestVerifyMFAStepUp_GrantFailureAfterConsume_FailsClosed
// (consume_first_fails_closed_test.go), which injects a CreateMFAStepUpGrant
// failure after a successful consume and confirms no grant is issued and the
// code stays consumed.
//
// verifyMFAStepUpCode checks code against the user's TOTP secret, falling
// back to a recovery code, mirroring the login second-factor verification.
// Returns (true, nil) on a confirmed match, (false, nil) on a confirmed
// negative result (the code genuinely doesn't match either path), and
// (false, err) on a storage failure -- err is wrapped with
// ErrMFAVerificationUnavailable only when NEITHER path reached a verdict at
// all (codeMatched stays false); the caller (VerifyMFAStepUp) uses exactly
// that wrap to decide whether to count the attempt toward the lockout (#2888
// round 2: a code confirmed correct, with only its anti-replay MarkTOTPStepUsed
// write failing, still counts, exactly like a wrong code would -- it must
// never be cheaper, lockout-wise, than a genuine bad guess, even though the
// RESPONSE this produces is already identical to a wrong code either way).
// The input's shape picks the one path that can verify it (isTOTPShaped), so
// a failed TOTP secret read never preempts a valid recovery code, and a
// recovery-lookup fault never overrides a conclusive TOTP verdict.
func (c *KeyorixCore) verifyMFAStepUpCode(ctx context.Context, userID uint, code string) (bool, error) {
	var storageErr error
	codeMatched := false // see VerifyMFACredentials / ErrMFAVerificationUnavailable
	// Exactly one path evaluates a given input, as in VerifyMFACredentials: a
	// six-digit code gets its verdict from the TOTP path alone, so a recovery-
	// lookup fault cannot make a wrong TOTP code read differently from a correct
	// one (#2894 review). See isTOTPShaped.
	if isTOTPShaped(code) {
		if secret, serr := c.loadTOTPSecret(ctx, userID); serr != nil {
			storageErr = serr
		} else if step, ok := c.validateTOTPStep(secret, code); ok {
			codeMatched = true
			// A panic in the anti-replay write is denied like its error
			// (#3277, markTOTPStepUsedAfterMatch): counted, mfa.error, the
			// wrong-code answer.
			if fresh, ferr := c.markTOTPStepUsedAfterMatch(ctx, userID, step); ferr != nil {
				storageErr = ferr
			} else if fresh {
				return true, nil
			}
		}
	} else {
		// A panic in the consume is answered like its error (#3557,
		// consumeRecoveryCodeRecovering): "unavailable", uncounted, mfa.error.
		consumed, cerr := c.consumeRecoveryCodeRecovering(ctx, c.storage, userID, code)
		if cerr != nil {
			storageErr = cerr
		} else if consumed {
			return true, nil
		}
	}
	if storageErr != nil && !codeMatched {
		storageErr = fmt.Errorf("%w: %w", ErrMFAVerificationUnavailable, storageErr)
	}
	return false, storageErr
}

// HasActiveMFAStepUp reports whether userID holds a current, unexpired step-up
// grant for the exact purpose given. Returns (false, nil) — not an error —
// when no matching grant exists. purpose is not optional: a grant minted for
// one purpose (e.g. restricted-secret reads) must never be read as
// authorizing a different one (e.g. an account-security-factor change).
func (c *KeyorixCore) HasActiveMFAStepUp(ctx context.Context, userID uint, purpose models.MFAStepUpPurpose) (bool, error) {
	grant, err := c.storage.GetActiveMFAStepUpGrant(ctx, userID, purpose, c.authEffectiveNow())
	if err != nil {
		return false, err
	}
	return grant != nil, nil
}

// DefaultMFAStepUpGrantRetention is the fallback MFAStepUpGrant retention
// window (config.ClassificationConfig.MFAStepUpGrantRetentionDays, 0 = this
// default) used when PruneMFAStepUpGrants is called with a non-positive
// retention.
const DefaultMFAStepUpGrantRetention = 30 * 24 * time.Hour

// PruneMFAStepUpGrants removes MFAStepUpGrant rows that expired more than
// `retention` ago (retention <= 0 falls back to
// DefaultMFAStepUpGrantRetention). `before`, when non-zero and EARLIER than
// the retention-derived cutoff, narrows the deletion window further —
// mirroring PruneLoginAttempts's clamp (CORE-RATE-003): the effective cutoff
// can never be LATER than now-retention, so a caller (originally including
// server/http/handlers/mfa_stepup_proxy.go's PruneMFAStepUpGrantsProxy,
// deleted along with the rest of the /system tier, ADR-108; server/main.go's
// store-mfa-002 scheduler is the live caller today) can only narrow the
// window, never widen it into an unbounded wipe. Returns
// the number of rows removed.
//
// Unlike PruneLoginAttempts, this does NOT emit an audit event. LoginAttempt
// rows are themselves the sole record that a login/rate-limit event ever
// happened, so PruneLoginAttempts audits every deletion (mirroring
// PurgeExpiredSoftDeletes/PurgeExpiredComplianceRecords). An MFAStepUpGrant
// row is different: its CREATION is already permanently, independently
// audited (VerifyMFAStepUp emits mfa.stepup_verified, and audit events are
// append-only / never purged — ADR-029), so the grant row itself is a
// short-lived operational copy, not the sole evidentiary record. Losing N of
// these to routine maintenance is unremarkable; a log line is proportionate
// to the lower stakes.
func (c *KeyorixCore) PruneMFAStepUpGrants(ctx context.Context, retention time.Duration, before time.Time) (int64, error) {
	if retention <= 0 {
		retention = DefaultMFAStepUpGrantRetention
	}
	cutoff := c.now().Add(-retention)
	if !before.IsZero() && before.Before(cutoff) {
		cutoff = before
	}

	n, err := c.storage.PruneMFAStepUpGrants(ctx, cutoff)
	if err != nil {
		return n, err
	}
	if n > 0 {
		log.Printf("MFA step-up grant prune removed %d row(s) expired before %s", n, cutoff.UTC().Format(time.RFC3339))
	}
	return n, nil
}
