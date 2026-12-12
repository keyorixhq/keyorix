package admin

import (
	"context"
	"fmt"
	"os"
	"os/user"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/kdfmeter"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// recoverAdminSummary reports what performRecoverAdmin actually did, for the
// command's own stdout report and the admin-notification message.
type recoverAdminSummary struct {
	userID                     uint
	username                   string
	webAuthnCredentialsCleared int
	sessionsRevoked            int
	recoveryKeyVersion         int
	keyless                    bool
	auditChainBroken           bool
	auditChainFirstBrokenID    uint
	// operator is the host OS account that ran the command (design §4: there is
	// no Keyorix identity to attribute an offline recovery to, the actor is the
	// host user). Recorded in the audit event and the admin notification.
	operator string
	// oneTimePassword is the plaintext credential just set on the recovered
	// account, for the CLI to print exactly once. Never logged, audited, or
	// included in the admin-notification text (recordRecoveryAuditEvent/
	// notifyAllAdmins only ever see the summary's OTHER fields) — the same
	// "displayed out-of-band, never persisted in clear" contract
	// CreateUserWithOneTimePassword's OneTimePasswordResult already has.
	oneTimePassword string
	// oneTimePasswordExpiresAt (UTC) is when that password stops working; the CLI
	// prints it and the audit event records it.
	oneTimePasswordExpiresAt time.Time
	// liftedState is the blocked account state (suspended, deprovisioned or an
	// unrecognised value) the recovery cleared because --force-unsuspend was
	// given, as read on the row lock; empty when the account was not blocked.
	liftedState string
}

// performRecoverAdmin is the whole recovery act (design §3): verify the
// target exists and holds a global-admin role, verify the recovery key
// (skipped entirely when keyless is true -- design §5's labs/demo escape
// hatch, gated by security.recover_admin.insecure_keyless_admin_recovery and never reachable
// from anywhere but a host-side config-file read, see recover_admin.go),
// then reset account state / password / MFA / WebAuthn / lockout / sessions
// on that ONE account, and record it. Every failure path returns before any
// storage write happens, except a wrong recovery key, which writes an
// admin.recover_admin_failed audit event (recordRecoveryKeyMismatch) and
// nothing else; the success audit event is written in the reset's own
// transaction, so a run whose row cannot be written resets nothing (ADR-112
// Amendment 9 rule 1), and regardless of whether the audit chain was already
// broken (design §4: a broken chain does not block recovery, it's recorded
// alongside it).
func performRecoverAdmin(ctx context.Context, store corestorage.Storage, userIdentifier, rawRecoveryKey string, keyless bool) (*recoverAdminSummary, error) {
	return performRecoverAdminWithTTL(ctx, store, userIdentifier, rawRecoveryKey, keyless, core.DefaultRecoveryOneTimePasswordExpiry)
}

// performRecoverAdminWithTTL is performRecoverAdmin with the lifetime of the
// one-time password it issues (security.recovery_one_time_password_ttl,
// OTP-EXPIRY-1). A non-positive otpTTL means the default: the password always
// gets an expiry.
func performRecoverAdminWithTTL(ctx context.Context, store corestorage.Storage, userIdentifier, rawRecoveryKey string, keyless bool, otpTTL time.Duration) (*recoverAdminSummary, error) {
	return performRecoverAdminOpts(ctx, store, userIdentifier, rawRecoveryKey, keyless, otpTTL, false)
}

// performRecoverAdminOpts is performRecoverAdminWithTTL with forceUnsuspend. A
// target whose account state is suspended or deprovisioned is a deliberate
// block (an admin's security action or an IdP deactivation), and an
// unrecognised state fails closed the same way (core.AccountLoginBlocked), so
// recovery refuses it, before any write, unless forceUnsuspend is true. The
// state is checked on the first read and again on the row lock inside the reset
// transaction. With forceUnsuspend the recovery proceeds and the audit event
// names the state that was lifted.
func performRecoverAdminOpts(ctx context.Context, store corestorage.Storage, userIdentifier, rawRecoveryKey string, keyless bool, otpTTL time.Duration, forceUnsuspend bool) (*recoverAdminSummary, error) {
	return performRecoverAdminDelivering(ctx, store, userIdentifier, rawRecoveryKey, keyless, otpTTL, forceUnsuspend, nil)
}

// performRecoverAdminDelivering is performRecoverAdminOpts that hands the
// one-time password to deliver BEFORE its hash is stored (ADMIN-OTP-DELIVERY-1):
// a password that cannot reach the operator is never set, so a closed or broken
// output can no longer leave the account locked behind a password nobody saw.
// A deliver error stores nothing. A nil deliver stores first and only returns
// the password in the summary (the tests that call performRecoverAdmin*).
func performRecoverAdminDelivering(ctx context.Context, store corestorage.Storage, userIdentifier, rawRecoveryKey string, keyless bool, otpTTL time.Duration, forceUnsuspend bool, deliver otpDelivery) (*recoverAdminSummary, error) {
	if otpTTL <= 0 {
		otpTTL = core.DefaultRecoveryOneTimePasswordExpiry
	}
	user, err := resolveTargetUser(ctx, store, userIdentifier)
	if err != nil {
		return nil, err
	}

	isAdmin, err := userHoldsGlobalAdminRole(ctx, store, user.ID)
	if err != nil {
		return nil, fmt.Errorf("check target's admin role: %w", err)
	}
	if !isAdmin {
		return nil, fmt.Errorf("account %q (id %d) does not hold a global-admin role -- "+
			"recover-admin is specifically for restoring ADMIN accounts, not general password reset", user.Username, user.ID)
	}

	summary := &recoverAdminSummary{
		userID:   user.ID,
		username: user.Username,
		keyless:  keyless,
		operator: hostOperator(),
	}
	// First check on the unlocked read, so a refusal needs no recovery key. The
	// authoritative check is repeated on the row lock inside the transaction below.
	if state := core.NormalizeAccountState(user.AccountState); core.AccountLoginBlocked(user.ID, state) {
		if !forceUnsuspend {
			recordRecoveryBlockedRefusal(ctx, store, summary, state)
			return nil, blockedStateError(user, state)
		}
		summary.liftedState = state
	}
	if !keyless {
		record, found, err := store.GetRecoveryKeyRecord(ctx)
		if err != nil {
			return nil, fmt.Errorf("read recovery-key record: %w", err)
		}
		if !found {
			return nil, fmt.Errorf("no recovery key has been generated on this install yet -- " +
				"run `keyorix-server admin recovery-key rotate` first, then retry recover-admin with the key it prints " +
				"(or enable security.recover_admin.insecure_keyless_admin_recovery, not recommended outside labs/demo use)")
		}
		if !recoverykey.Verify(rawRecoveryKey, record.KeyHash) {
			recordRecoveryKeyMismatch(ctx, store, summary, record.KeyVersion)
			return nil, fmt.Errorf("recovery key does not match")
		}
		summary.recoveryKeyVersion = record.KeyVersion
	}

	now := time.Now()
	expiresAt := now.Add(otpTTL).UTC()
	summary.oneTimePasswordExpiresAt = expiresAt
	chainNote := recoveryChainVerdict(ctx, store, summary)

	// A one-time password the recovered admin can actually log in with, not an
	// empty hash: kdfmeter.CompareHashAndPassword (VerifyPasswordCredentials,
	// internal/core/auth.go) fails unconditionally against "" for every
	// password, so clearing the hash outright left the one documented
	// emergency-recovery path ending in the account still being locked out —
	// found live, see the PR this comment landed with. Reuses
	// core.GenerateInitialCredential (the same policy-compliant generator
	// CreateUserWithOneTimePassword uses for new-user onboarding, ADR-028 Part
	// E) and core.PasswordHashCost (the same live bcrypt work factor every
	// other password hash in this codebase is generated with) rather than a
	// separate generator/cost here, so this credential is indistinguishable in
	// strength from any other the system issues.
	otp, err := core.GenerateInitialCredential()
	if err != nil {
		return nil, fmt.Errorf("generate one-time password: %w", err)
	}
	otpHash, err := kdfmeter.GenerateFromPassword([]byte(otp), core.PasswordHashCost())
	if err != nil {
		return nil, fmt.Errorf("hash one-time password: %w", err)
	}
	if err := deliverBeforeStore(deliver, otp, expiresAt); err != nil {
		return nil, err
	}

	// refusedState is set when the re-check on the row lock refuses, so the
	// refusal is audited after the transaction has rolled back.
	refusedState := ""
	err = store.WithTransaction(ctx, func(tx corestorage.Storage) error {
		// Re-validated on the row lock: the account may have been suspended or
		// reactivated since the read above (a live server can still write under the
		// admin --force lock bypass). liftedState comes from the locked row.
		locked, err := tx.LockUserForUpdate(ctx, user.ID)
		if err != nil {
			return fmt.Errorf("lock account: %w", err)
		}
		summary.liftedState = ""
		if state := core.NormalizeAccountState(locked.AccountState); core.AccountLoginBlocked(locked.ID, state) {
			if !forceUnsuspend {
				refusedState = state
				return blockedStateError(locked, state)
			}
			summary.liftedState = state
		}
		if err := tx.SetAccountState(ctx, user.ID, core.AccountPasswordResetRequired, now); err != nil {
			return fmt.Errorf("reactivate account: %w", err)
		}
		// password_reset_required (set above, same transaction) confines the
		// resulting session to the password-change allowlist until a real
		// password is chosen (internal/core/auth.go's AccountLoginBlocked/login
		// middleware) — this OTP is deliberately NOT a normal, indefinitely
		// reusable credential.
		if err := tx.SetPasswordHash(ctx, user.ID, string(otpHash), now); err != nil {
			return fmt.Errorf("set one-time password: %w", err)
		}
		// Same transaction as the hash (SetPasswordHash clears any prior expiry):
		// the credential never exists without its expiry (OTP-EXPIRY-1).
		if err := tx.SetOneTimePasswordExpiry(ctx, user.ID, &expiresAt, now); err != nil {
			return fmt.Errorf("set one-time password expiry: %w", err)
		}
		if err := tx.SetUserMFAEnabled(ctx, user.ID, false); err != nil {
			return fmt.Errorf("clear MFA enrollment flag: %w", err)
		}
		if err := tx.DeleteMFAForUser(ctx, user.ID); err != nil {
			return fmt.Errorf("clear MFA secret/recovery codes: %w", err)
		}
		creds, err := tx.ListWebAuthnCredentials(ctx, user.ID)
		if err != nil {
			return fmt.Errorf("list WebAuthn credentials: %w", err)
		}
		for _, c := range creds {
			if err := tx.DeleteWebAuthnCredential(ctx, user.ID, c.ID); err != nil {
				return fmt.Errorf("delete WebAuthn credential %d: %w", c.ID, err)
			}
		}
		summary.webAuthnCredentialsCleared = len(creds)
		// The flag with the rows: a WebAuthnEnabled account with no credential is
		// asked at login for a passkey it no longer has (a permanent lockout).
		if err := tx.SetUserWebAuthnEnabled(ctx, user.ID, false); err != nil {
			return fmt.Errorf("clear WebAuthn flag: %w", err)
		}
		if err := tx.UpdateLoginLockoutState(ctx, user.ID, 0, nil, nil, 0); err != nil {
			return fmt.Errorf("clear login-lockout state: %w", err)
		}
		tokens, err := tx.ListSessionTokenHashesForUser(ctx, user.ID)
		if err != nil {
			return fmt.Errorf("list sessions: %w", err)
		}
		summary.sessionsRevoked = len(tokens)
		if err := tx.DeleteSessionsForUserExcept(ctx, user.ID, 0); err != nil {
			return fmt.Errorf("revoke sessions: %w", err)
		}
		return recordRecoveryAuditEvent(ctx, tx, summary, chainNote)
	})
	if err != nil {
		if refusedState != "" {
			recordRecoveryBlockedRefusal(ctx, store, summary, refusedState)
		}
		if err := otpStoreOutcome(ctx, store, user.ID, string(otpHash), deliver, err); err != nil {
			return nil, err
		}
	}
	summary.oneTimePassword = otp

	return summary, nil
}

// recoveryChainVerdict and recordRecoveryAuditEvent record this recovery in
// the audit chain.
// Inherits refuseIfAuditChainBroken's own posture (local_audit_chain.go):
// there is deliberately no auto-repair of a broken chain, because silently
// "fixing" a chain that may reflect tampering would destroy the evidence.
// recover-admin does the same -- verify first, still perform (and record)
// the recovery regardless of the verdict (refusing an admin recovery over an
// unrelated integrity fault would be the worse outcome -- the auth-boundary
// lockout-vs-bypass asymmetry: recovery is the recoverable, visible side of
// that tradeoff), and surface the broken-chain fact loudly rather than
// silently.
//
// Design §4's idea that recover-admin writes a chain restart is retired
// (docs/design/recovery-options.md §2 "recover-admin"): recover-admin NEVER
// seals or restarts the chain. Accepting a loss is a separate, deliberate,
// audited act with its own evidence, `admin audit accept-loss`
// (audit_accept_loss.go); folding it into a lockout recovery would let a
// recovery silently bless tampering. What this does: verify the chain before
// writing and, when broken, name the exact broken row in both a loud stderr
// warning and the event's own Description, so "recovery happened while the
// audit trail was already compromised" is recorded. Guard:
// TestPerformRecoverAdmin_NeverSealsALoss.
//
// recoveryChainVerdict runs the check before the reset transaction and returns
// the note the event carries; recordRecoveryAuditEvent writes the event through
// that transaction (tx) and fails it when the row cannot be written, so an
// audit outage resets nothing (FIX-AUDIT-OUTAGE-ADMIN-CLI-1, guard:
// TestPerformRecoverAdmin_AuditOutage_GrantsNothing).
func recoveryChainVerdict(ctx context.Context, store corestorage.Storage, summary *recoverAdminSummary) string {
	verification, err := store.VerifyAuditChain(ctx, nil)
	if err != nil {
		// err is a storage error: the row says only that the check did not run.
		fmt.Fprintf(os.Stderr, "note: could not verify audit chain integrity before this event: %v\n", err)
		return " -- note: could not verify audit chain integrity before this event (the cause is on the operator's console)"
	}
	if verification.Valid {
		return ""
	}
	summary.auditChainBroken = true
	if verification.FirstBrokenID != nil {
		summary.auditChainFirstBrokenID = *verification.FirstBrokenID
	}
	return fmt.Sprintf(" -- WARNING: the audit chain was ALREADY BROKEN before this event (first broken row: %d, reason: %s); "+
		"this recovery proceeded anyway (refusing would be a worse outcome than a recorded, visible recovery)",
		summary.auditChainFirstBrokenID, verification.Reason)
}

// recordRecoveryAuditEvent writes the admin.recover_admin event through the
// reset transaction tx; an error rolls the reset back.
func recordRecoveryAuditEvent(ctx context.Context, tx corestorage.Storage, summary *recoverAdminSummary, chainNote string) error {
	keyDetail := fmt.Sprintf("recovery key generation %d", summary.recoveryKeyVersion)
	if summary.keyless {
		keyDetail = "KEYLESS MODE -- no recovery key was checked (security.recover_admin.insecure_keyless_admin_recovery)"
	}
	lifted := ""
	if summary.liftedState != "" {
		lifted = fmt.Sprintf("; the account was %s and --force-unsuspend lifted that state", describeBlockedState(summary.liftedState))
	}
	description := fmt.Sprintf(
		"keyorix-server admin recover-admin, run by host user %s, restored account %q (user id %d): reactivated, password reset required, "+
			"MFA cleared, %d WebAuthn credential(s) cleared, login-lockout cleared, %d session(s) revoked (%s); one-time password expires %s%s%s",
		summary.operator, summary.username, summary.userID, summary.webAuthnCredentialsCleared, summary.sessionsRevoked, keyDetail,
		summary.oneTimePasswordExpiresAt.UTC().Format(time.RFC3339), lifted, chainNote)

	uid := summary.userID
	ok := true
	// audit-direct-ok: hardcodes ActorType adminActorType ("admin_cli") -- host-side, no network
	// listener (ADR-108 §B). Sets UserID to the RECOVERED account's id (docs/design-b2-recover-admin.md
	// §4: "target user" is required audit content), not an acting identity: the actor is the host OS
	// user. ActorType is never "machine_identity", so emitAudit's corrections do not apply here.
	// Written through the reset's own transaction (tx).
	if err := tx.LogAuditEvent(ctx, &models.AuditEvent{
		EventType:   "admin.recover_admin",
		UserID:      &uid,
		Description: withLockBypassNote(description),
		Success:     &ok,
		ActorType:   adminActorType,
		EventTime:   time.Now(),
	}); err != nil {
		// Fail closed: an unaudited admin recovery is not allowed (ADR-112 Amendment 9 rule 1).
		return fmt.Errorf("could not write the admin.recover_admin audit event, nothing was recovered: %w", err)
	}
	return nil
}

// recordRecoveryKeyMismatch writes the audit event for a recover-admin attempt
// refused because the recovery key did not match (Success=false), the
// counterpart of admin.recover_admin as auth.login_failed is of auth.login:
// host access plus key guessing against an admin account must reach the
// audit chain, not only the operator's terminal. Names the host user, the
// target and the key generation; never the key typed or its hash. Best effort:
// the refusal stands either way.
func recordRecoveryKeyMismatch(ctx context.Context, store corestorage.Storage, summary *recoverAdminSummary, keyVersion int) {
	uid := summary.userID
	failed := false
	// audit-direct-ok: hardcodes ActorType adminActorType ("admin_cli") for a refused `keyorix-server
	// admin recover-admin` attempt (recovery key did not match) -- host-side, no network listener
	// (ADR-108 §B). UserID is only the TARGET account, never an acting identity, and ActorType is never
	// "machine_identity", so emitAudit's stamp has nothing to correct here.
	err := store.LogAuditEvent(ctx, &models.AuditEvent{
		EventType: "admin.recover_admin_failed",
		UserID:    &uid,
		Description: withLockBypassNote(fmt.Sprintf(
			"keyorix-server admin recover-admin, run by host user %s, for account %q (user id %d): refused, the recovery key did not match (stored generation %d); nothing was changed",
			summary.operator, summary.username, summary.userID, keyVersion)),
		Success:   &failed,
		ActorType: adminActorType,
		EventTime: time.Now(),
	})
	if err != nil {
		fmt.Printf("note: could not record this refused attempt to the audit chain (%v)\n", err)
	}
}

// recordRecoveryBlockedRefusal writes the audit event for a recover-admin
// attempt refused because the target is suspended, deprovisioned or in an
// unrecognised account state and --force-unsuspend was not given
// (Success=false). Best effort; the refusal stands either way.
func recordRecoveryBlockedRefusal(ctx context.Context, store corestorage.Storage, summary *recoverAdminSummary, state string) {
	uid := summary.userID
	failed := false
	// audit-direct-ok: hardcodes ActorType adminActorType ("admin_cli") for a recover-admin attempt
	// refused because the target is suspended or deprovisioned (#3991) -- same shape as
	// recordRecoveryKeyMismatch: UserID is only the target, never an acting identity.
	err := store.LogAuditEvent(ctx, &models.AuditEvent{
		EventType: "admin.recover_admin_failed",
		UserID:    &uid,
		Description: withLockBypassNote(fmt.Sprintf(
			"keyorix-server admin recover-admin, run by host user %s, for account %q (user id %d): refused, the account is %s and --force-unsuspend was not given; nothing was changed",
			summary.operator, summary.username, summary.userID, describeBlockedState(state))),
		Success:   &failed,
		ActorType: adminActorType,
		EventTime: time.Now(),
	})
	if err != nil {
		fmt.Printf("note: could not record this refused attempt to the audit chain (%v)\n", err)
	}
}

// isDeliberateBlock reports whether state is one of the two block states an
// actor sets on purpose (suspended, deprovisioned). Any other state that
// core.AccountLoginBlocked reports as blocked is an unrecognised value it fails
// closed on.
func isDeliberateBlock(state string) bool {
	switch strings.TrimSpace(state) {
	case core.AccountSuspended, core.AccountDeprovisioned:
		return true
	}
	return false
}

// describeBlockedState names a blocking account state for the audit events and
// the admin notification. The raw value is always quoted: an unrecognised one
// comes straight from the database.
func describeBlockedState(state string) string {
	if isDeliberateBlock(state) {
		return fmt.Sprintf("in the %q state", state)
	}
	return fmt.Sprintf("in an unrecognised account state %q", state)
}

// blockedStateError is the refusal recover-admin returns for a blocked target
// without --force-unsuspend.
func blockedStateError(user *models.User, state string) error {
	if isDeliberateBlock(state) {
		return fmt.Errorf("account %q (id %d) is in the %q state, which blocks login on purpose -- "+
			"recover-admin does not lift it by default. If you intend to, run the command again with --force-unsuspend "+
			"(the audit event records the state that was lifted); nothing was changed", user.Username, user.ID, state)
	}
	return fmt.Errorf("account %q (id %d) has an unrecognised account state %q, which Keyorix never writes, so login "+
		"is blocked (failing closed) -- recover-admin does not replace it by default. Check how that value got there; "+
		"if you intend to recover the account anyway, run the command again with --force-unsuspend "+
		"(the audit event records the state that was replaced); nothing was changed", user.Username, user.ID, state)
}

// hostOperator names the host OS account running this process, as
// "name (uid N)", for attributing an offline admin action (design §4). Falls
// back to $USER, then "unknown": attribution is best-effort and must never
// block a recovery.
func hostOperator() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return fmt.Sprintf("%q (uid %s)", u.Username, u.Uid)
	}
	if name := os.Getenv("USER"); name != "" {
		return fmt.Sprintf("%q (uid unknown)", name)
	}
	return "unknown"
}
