// recover_admin.go implements `keyorix-server admin recover-admin`
// (docs/design-b2-recover-admin.md §3): restores a locked-out admin account
// after host access AND the offline recovery key (recovery_key.go) are both
// verified. The recovery act is identical regardless of WHY the account is
// inaccessible (lost password, lost MFA, login-lockout) -- these cases go
// through the same reset below (design §3/§9 addendum 4). A suspended,
// deprovisioned or unrecognised account state is a block recovery refuses
// unless --force-unsuspend is given (performRecoverAdminOpts).
//
// Deliberately bypasses internal/core entirely, calling storage.Storage
// primitives directly (same ADR-049 CLI-storage-factory pattern every other
// admin command uses): core's own equivalents (ReactivateUser, DisableMFA,
// RevokeUserSessions, ...) all require either a working re-authentication
// factor (exactly what this command exists for a user who has LOST) or an
// acting adminID subject to the normal admin-rank ceiling (there is no
// Keyorix identity to attribute this action to -- the actor is the host OS
// user, per design §4). Calling the raw storage layer is not a shortcut
// around those checks; it is the correct layer for an operation whose only
// authority is host access + the recovery key, neither of which the RBAC
// ceiling model has any way to represent.
package admin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var (
	recoverAdminUser string
	recoverAdminKey  string
	// recoverAdminForceUnsuspend lets the recovery proceed on an account whose state
	// is suspended or deprovisioned (a deliberate block that recovery otherwise respects).
	recoverAdminForceUnsuspend bool
)

var recoverAdminCmd = &cobra.Command{
	Use:   "recover-admin",
	Short: "Restore a locked-out admin account using the local recovery key",
	Long: `recover-admin restores an existing admin account that has a lost password,
has lost MFA, or is login-locked -- these cases go through the identical reset.
A suspended or deprovisioned account is refused unless --force-unsuspend is
given (see below). Requires BOTH host access (running this command) AND
the local recovery key -- knowing the
key alone, or holding the host alone, is not enough.

--recovery-key must be exactly "-": the key is always read from stdin, never
a command-line argument, to keep it out of shell history and process listings.
Omit it entirely if security.recover_admin.insecure_keyless_admin_recovery is enabled in this
host's config (a labs/demo escape hatch -- see the config field's own doc
comment for why this is not recommended for a real deployment).

What this resets, on the target account ONLY: sets the account state to
password-reset-required, sets a one-time password (printed once, forcing a real reset on next login),
clears MFA enrollment and every WebAuthn credential (forcing re-enrollment),
clears any login-lockout state, and revokes every existing session.

An account whose state is suspended (an admin's security action) or
deprovisioned (an identity-provider deactivation) is refused by default,
because that block is deliberate; so is an account whose state is a value
Keyorix does not recognise (login already fails closed on it). Pass
--force-unsuspend to recover it anyway; the audit event and the admin
notification then record the state that was lifted. It never
touches any other account, role, project, secret, or the KEK. Every use
writes an audit-chain event and notifies every current admin, whether or not
the server is running.

Exit codes: 0 on success, 1 on any failure (see the printed error message).`,
	RunE: runRecoverAdmin,
}

func init() {
	recoverAdminCmd.Flags().StringVar(&recoverAdminUser, "user", "", "The account to recover: numeric user ID or email address (required)")
	recoverAdminCmd.Flags().StringVar(&recoverAdminKey, "recovery-key", "", `Must be "-" -- the key is read from stdin, never a CLI argument (required unless security.recover_admin.insecure_keyless_admin_recovery is enabled)`)
	recoverAdminCmd.Flags().BoolVar(&recoverAdminForceUnsuspend, "force-unsuspend", false, "Recover the account even if it is suspended or deprovisioned (otherwise refused); the audit event records the lifted state")
	rootCmd.AddCommand(recoverAdminCmd)
}

func runRecoverAdmin(cmd *cobra.Command, args []string) error {
	if recoverAdminUser == "" {
		return fmt.Errorf("--user is required (numeric user ID or email address)")
	}
	out := cmd.OutOrStdout()
	if err := refuseOTPOutputThatDiscards("recover-admin", out); err != nil {
		return err
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	keyless := cfg.Security.RecoverAdmin.KeylessMode

	var key []byte
	defer func() { clear(key[:cap(key)]) }()
	if keyless {
		// design §1/§5: keyless mode collapses host access and admin access
		// into one trust boundary -- loud every time, never a silent
		// downgrade, matching the startup warning's own "every boot, not
		// just the first" posture.
		fmt.Fprintln(os.Stderr, "WARNING: keyless mode is enabled (security.recover_admin.insecure_keyless_admin_recovery) -- "+
			"proceeding on HOST ACCESS ALONE, no recovery key required or checked. This collapses host access "+
			"and admin access into one trust boundary.")
		if recoverAdminKey != "" && recoverAdminKey != "-" {
			return fmt.Errorf(`--recovery-key must be exactly "-", or omitted entirely in keyless mode`)
		}
	} else {
		if recoverAdminKey != "-" {
			return fmt.Errorf(`--recovery-key must be exactly "-" -- the key is read from stdin, never passed as a value here`)
		}
		key, err = readRecoveryKeyFromStdin()
		if err != nil {
			return err
		}
	}

	// Held for the WHOLE run (same reasoning as recovery-key rotate): a
	// concurrent recover-admin/rotate-key invocation must not observe a
	// half-applied recovery.
	lock, err := acquireDatabaseLock(cfg)
	if err != nil {
		return err
	}
	defer lock.Release() //nolint:errcheck

	var summary *recoverAdminSummary
	err = withUsableStorage(cfg, func(store corestorage.Storage) error {
		s, err := performRecoverAdminDelivering(context.Background(), store, recoverAdminUser, string(key), keyless,
			cfg.Security.GetRecoveryOneTimePasswordExpiry(), recoverAdminForceUnsuspend,
			oneTimePasswordWriter(out, "After that, login with it is refused like a wrong password; run recover-admin again for a new one."))
		summary = s
		return err
	})
	if err != nil {
		return fmt.Errorf("recover-admin: %w", err)
	}

	// The one-time password was written above, before it was stored; the status
	// lines below are best effort (the account is reset either way).
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintf(out, "Recovered admin account: %s (user id %d). The one-time password above is now set.\n", summary.username, summary.userID)
	if summary.liftedState != "" {
		_, _ = fmt.Fprintf(out, "Lifted the %q state (--force-unsuspend).\n", summary.liftedState)
	}
	_, _ = fmt.Fprintln(out, "Reset: account state, password, MFA enrollment,")
	_, _ = fmt.Fprintf(out, "  %d WebAuthn credential(s), login-lockout state, %d active session(s).\n",
		summary.webAuthnCredentialsCleared, summary.sessionsRevoked)
	if cfg.Security.RequireMFA {
		// #3024: the login this password allows is a setup-only session.
		_, _ = fmt.Fprintf(out, "Log in as %q with this password. That session lasts at most %d minutes and can only set a new\n",
			summary.username, int(core.SetupSessionTTL.Minutes()))
		_, _ = fmt.Fprintln(out, "password (keyorix change-password) and enrol a second factor (keyorix mfa enroll + activate), in either")
		_, _ = fmt.Fprintln(out, "order. When both are done it ends; log in again with the new password and a code.")
	} else {
		_, _ = fmt.Fprintf(out, "Log in as %q with this password; you will be required to set a new one immediately.\n", summary.username)
	}
	if summary.auditChainBroken {
		fmt.Fprintf(os.Stderr, "WARNING: the audit chain was already broken before this run (first broken row: %d). "+
			"This recovery was still performed and is recorded as a new chain segment -- see the audit log.\n",
			summary.auditChainFirstBrokenID)
	}

	notifyErr := withUsableStorage(cfg, func(store corestorage.Storage) error {
		keyDetail := fmt.Sprintf("generation %d of the recovery key", summary.recoveryKeyVersion)
		if summary.keyless {
			keyDetail = "KEYLESS MODE (host access alone, no recovery key checked)"
		}
		notifyAllAdmins(store, "Admin account recovered", recoverAdminNotification(summary, keyDetail))
		return nil
	})
	if notifyErr != nil {
		_, _ = fmt.Fprintf(out, "note: could not notify admins (%v)\n", notifyErr)
	}

	return nil
}

// recoverAdminNotification is the text every admin is notified with after a
// recovery. When --force-unsuspend lifted a block it says so: the admin who set
// that block is the one who most needs to know it was overridden.
func recoverAdminNotification(summary *recoverAdminSummary, keyDetail string) string {
	lifted := ""
	if summary.liftedState != "" {
		lifted = fmt.Sprintf(" The account was %s; --force-unsuspend lifted that state.", describeBlockedState(summary.liftedState))
	}
	return fmt.Sprintf("keyorix-server admin recover-admin, run by host user %s, restored account %q (user id %d) on this host, "+
		"using %s.%s If you did not expect this, investigate immediately.",
		summary.operator, summary.username, summary.userID, keyDetail, lifted)
}

// maxRecoveryKeyInput bounds what readRecoveryKeyFromStdin keeps: the key as
// shown (52 symbols, ten dashes, two lines with their indent) is under 80 bytes,
// so this leaves room for any reasonable spacing while the buffer never grows.
const maxRecoveryKeyInput = 1024

// readRecoveryKeyFromStdin reads the recovery key the way the ceremony shows it:
// the sheet and the screen print it on two lines (writeKey), so it keeps reading
// lines until the input holds recoverykey.KeyLength symbols, as Normalize counts
// them (dashes and whitespace, line breaks included, do not count), or input
// ends. The key on one line, on two, or re-wrapped over more is read in full;
// one line too few ends at end of input with a short key, which the verifier
// refuses like any wrong key (one refused attempt, one audit row). On a terminal
// the key is not echoed and every line is read here, so no part of it reaches
// the shell. The caller wipes the returned bytes.
func readRecoveryKeyFromStdin() ([]byte, error) {
	key := make([]byte, 0, maxRecoveryKeyInput)
	var err error
	if stdinIsTerminal() {
		key, err = readRecoveryKeyFromTerminal(key)
	} else {
		key, err = readRecoveryKeyLines(key, readStdinLineInto, nil)
	}
	if err != nil {
		clear(key[:cap(key)])
		return nil, err
	}
	if recoveryKeySymbols(key) == 0 {
		clear(key[:cap(key)])
		return nil, fmt.Errorf("no recovery key read from stdin")
	}
	return key, nil
}

// readRecoveryKeyLines appends lines from next to key until key holds a full
// key's symbols, input ends or the buffer is full. after, when set, is called
// after each line that leaves the key short, with the symbols read so far.
func readRecoveryKeyLines(key []byte, next func([]byte) ([]byte, error), after func(symbols int)) ([]byte, error) {
	for {
		var err error
		key, err = next(key)
		n := recoveryKeySymbols(key)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return key, nil
			}
			return key, fmt.Errorf("read recovery key from stdin: %w", err)
		}
		if n >= recoverykey.KeyLength || len(key) == cap(key) {
			return key, nil
		}
		if after != nil {
			after(n)
		}
	}
}

// recoveryKeySymbols counts the runes of b that recoverykey.Normalize keeps.
func recoveryKeySymbols(b []byte) int {
	n := 0
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		b = b[size:]
		if r != '-' && !unicode.IsSpace(r) {
			n++
		}
	}
	return n
}

// readHiddenTerminalLine reads one line from the terminal on stdin without
// echoing it. A variable so a test can stand in for a terminal.
var readHiddenTerminalLine = func() ([]byte, error) {
	return term.ReadPassword(int(os.Stdin.Fd())) // #nosec G115 -- a file descriptor fits an int
}

// readRecoveryKeyFromTerminal prompts on stderr and reads the key line by line
// with echo off. Ctrl-C or SIGTERM while it waits restores the terminal's echo
// before the process exits; nothing has been opened or changed at that point.
func readRecoveryKeyFromTerminal(key []byte) ([]byte, error) {
	fd := int(os.Stdin.Fd()) // #nosec G115 -- a file descriptor fits an int
	if state, err := term.GetState(fd); err == nil {
		sigs := make(chan os.Signal, 1)
		done := make(chan struct{})
		signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
		go func() {
			select {
			case <-sigs:
				_ = term.Restore(fd, state)
				fmt.Fprintln(os.Stderr, "\nInterrupted: no recovery key was read, nothing was changed.")
				os.Exit(130)
			case <-done:
			}
		}()
		defer func() { signal.Stop(sigs); close(done) }()
	}
	fmt.Fprintf(os.Stderr, "Recovery key (%d symbols; typing is not shown). Type or paste it as on the sheet, Enter after each line:\n", recoverykey.KeyLength)
	next := func(dst []byte) ([]byte, error) {
		line, err := readHiddenTerminalLine()
		n := min(len(line), cap(dst)-len(dst))
		dst = append(dst, line[:n]...)
		clear(line)
		if err == nil && len(dst) < cap(dst) {
			dst = append(dst, '\n')
		}
		return dst, err
	}
	key, err := readRecoveryKeyLines(key, next, func(symbols int) {
		fmt.Fprintf(os.Stderr, "%d of %d symbols so far; go on with the next line (Ctrl-D ends the input):\n", symbols, recoverykey.KeyLength)
	})
	fmt.Fprintln(os.Stderr)
	return key, err
}

// resolveTargetUser parses --user as either a numeric ID or an email
// address, per design §3's "--user <email-or-id>".
func resolveTargetUser(ctx context.Context, store corestorage.Storage, identifier string) (*models.User, error) {
	// bitSize 32: user IDs fit in 32 bits on every platform, and a parsed value can never
	// overflow the uint conversion below (CodeQL go/incorrect-integer-conversion). An
	// out-of-range number is not a valid ID and falls through to the email lookup.
	if id, err := strconv.ParseUint(identifier, 10, 32); err == nil {
		user, err := store.GetUser(ctx, uint(id))
		if err != nil {
			return nil, fmt.Errorf("no account with id %d: %w", id, err)
		}
		return user, nil
	}
	user, err := store.GetUserByEmail(ctx, identifier)
	if err != nil {
		return nil, fmt.Errorf("no account with email %q: %w", identifier, err)
	}
	return user, nil
}

// printOneTimePassword is the single place a host command (recover-admin,
// reset-mfa) shows a freshly generated one-time password to the operator, and
// reports a failed write (oneTimePasswordWriter: nothing is stored then).
// Keeping one sink keeps one reviewed CodeQL dismissal for it: the codeql gate
// matches by (rule, file), so a second print site in another file would be a
// new alert.
func printOneTimePassword(w io.Writer, otp string) error {
	// Intentional one-time display to the operator, same as user create OTP
	// (cli/cmd/user.go) -- this stdout line is the only channel by which a
	// freshly generated recovery password can reach the person recovering
	// the account. The codeql[...] tag must be the single comment line
	// directly above the sink (AlertSuppression.qll requires the comment's
	// own end line == alert line - 1; see internal/connect/vault.go for the
	// same constraint documented at its own suppression site).
	// codeql[go/clear-text-logging]
	_, err := fmt.Fprintf(w, "  %s\n", otp)
	return err
}
