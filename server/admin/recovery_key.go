// recovery_key.go implements `keyorix-server admin recovery-key rotate`
// (docs/design-b2-recover-admin.md §2): generates or rotates the local
// admin recovery key, the offline second factor `recover-admin` (§3)
// consumes to restore a locked-out admin account. Separate command group
// from recover-admin itself: rotating the key is a standalone
// administrative action, not tied to any account being locked out (§9
// review addendum 3's "existing installs with no recovery key" retrofit
// path uses this exact same command).
package admin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"filippo.io/age"
	"github.com/keyorixhq/keyorix/internal/config"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/spf13/cobra"
)

var recoveryKeyCmd = &cobra.Command{
	Use:   "recovery-key",
	Short: "Manage the local admin recovery key",
	Long: `The recovery key is a 256-bit offline second factor: host access ("something
you are") plus this key ("something you have") let 'keyorix-server admin
recover-admin' restore a locked-out admin account with no network path. Only
a SHA-256 verifier of the key is ever stored server-side -- the key itself
is shown once, at generation/rotation time, and nowhere else.`,
}

var (
	rotateRecoveryKeyRecipient string
	rotateRecoveryKeyOutput    string
	rotateRecoveryKeyFile      string
)

var rotateRecoveryKeyCmd = &cobra.Command{
	Use:   "rotate",
	Short: "Generate a fresh recovery key, replacing any existing one",
	Long: `Generates a new 256-bit recovery key and overwrites the stored verifier in one
write, bumping the key generation counter. If no key exists yet (an install
that predates this feature), this generates the FIRST one -- same command,
same rules.

On a terminal (stdin and stdout), the key ceremony runs: the key is shown
once with the storage rules, you may save a printable recovery sheet (0600,
never inside the server's data directories) or show a QR code, then the screen
is erased and you type back one 5-character group of the key from your stored
copy. Only then is the new key stored; any other ending (Ctrl-C, end of input,
15 minutes without input, three wrong answers) changes nothing and deletes the
sheets written in that run.

The new key is never written to a log or the audit chain, and cannot be
recovered if lost -- losing it just means running 'rotate' again. The OLD key
stops verifying the instant the new one is stored; there is no grace window.

Without a terminal on stdin and stdout 'rotate' refuses, before anything is
changed, unless you say where the key goes:

--recovery-key-file <path> writes the recovery sheet (the plaintext key with
its key id, generation and storage rules) to that file: mode 0600, never
inside the server's data directories, never over an existing file or through
a symlink, synced and read back. Only then is the new key stored; if storing
fails the file is deleted again. Stdout carries the key id, the generation and
the path, never the key. Move the file to offline storage and delete it from
this host.

--recipient <age1pq1... hybrid key | age1... key | path to an ssh-ed25519
public key file> delivers the key ONLY age-encrypted to that recipient -- the
plaintext key is never written anywhere in this mode. The key is encrypted
and written out BEFORE it is stored: a failed encryption or write leaves the
old key valid. Decrypt with: age -d -i <identity file> <output>. Prefer a
hybrid post-quantum recipient (age1pq1..., from 'age-keygen -pq'): a
classical recipient still works but prints a warning, because an
age-encrypted recovery key harvested today opens to a future quantum
attacker. --output <file> writes the encrypted result to that file (mode
0600, refuses to overwrite an existing file) instead of stdout; --output
requires --recipient and never holds the plaintext key.

--recovery-key-file cannot be combined with --recipient or --output.`,
	RunE: runRotateRecoveryKey,
}

func init() {
	rotateRecoveryKeyCmd.Flags().StringVar(&rotateRecoveryKeyRecipient, "recipient", "",
		`Encrypt the printed key to this age1pq1... (hybrid, post-quantum) or age1... recipient, or to the ssh-ed25519 public key in this file, instead of printing it in plaintext`)
	rotateRecoveryKeyCmd.Flags().StringVar(&rotateRecoveryKeyOutput, "output", "",
		`Write the --recipient-encrypted key to this file (0600, refuses to overwrite) instead of stdout; requires --recipient`)
	rotateRecoveryKeyCmd.Flags().StringVar(&rotateRecoveryKeyFile, "recovery-key-file", "",
		`Write the recovery sheet with the plaintext key to this new file (0600, outside the data directories, never overwritten) instead of running the key ceremony; needed without a terminal unless --recipient is given`)
	recoveryKeyCmd.AddCommand(rotateRecoveryKeyCmd)
	rootCmd.AddCommand(recoveryKeyCmd)
}

func runRotateRecoveryKey(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	// Every refusal below comes before the config is read, the lock is taken
	// or a key is generated: a refused run changes nothing.
	flags := recoveryKeyFlags{file: rotateRecoveryKeyFile, recipient: rotateRecoveryKeyRecipient, output: rotateRecoveryKeyOutput}
	recipient, err := checkRecoveryKeyFlags("recovery-key rotate", flags, out, cmd.ErrOrStderr())
	if err != nil {
		return err
	}
	// Without a terminal on both stdin and stdout nobody can read the key off
	// the screen and type part of it back, so the key goes only where the
	// operator said: a sheet file or an age recipient (ADR-108 Amendment 1).
	ceremony := rotateRecoveryKeyFile == "" && rotateRecoveryKeyRecipient == ""
	if ceremony && (!stdinIsTerminal() || !outputIsTerminal(out)) {
		return errors.New("recovery-key rotate: no terminal, so the key would land in a log or a pipe. " + recoveryKeyNoTerminalHint) //nolint:staticcheck // ST1005: sentences an operator reads; the wording is ADR-108 Amendment 1's
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	// Held for the WHOLE run (design §2: "under the exclusive admin lock, so
	// a concurrent recover-admin run can't observe a half-rotated state") --
	// acquired before generating the key, released only on return.
	lock, err := acquireDatabaseLock(cfg)
	if err != nil {
		return err
	}
	defer lock.Release() //nolint:errcheck

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if ceremony {
		return runRecoveryKeyCeremony(ctx, cfg, cmd.InOrStdin(), out)
	}
	return runRecoveryKeyUnattended(ctx, cfg, out, recoveryKeyDelivery{
		sheetPath: rotateRecoveryKeyFile, recipient: recipient, outputPath: rotateRecoveryKeyOutput,
	})
}

// outputDiscards reports an output that is a device other than a terminal (the
// null device, which is also what a closed stdout becomes), or one that cannot
// be examined. A pipe, a socket, a regular file and a test's buffer do not count.
func outputDiscards(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return true
	}
	return info.Mode()&os.ModeDevice != 0 && !outputIsTerminal(w)
}

// storeRecoveryKeyRecord stores the new verifier and writes its
// admin.recovery_key.<action> audit event in one transaction, after checking
// that the stored record is still the one (found, oldVersion, oldHash) the run
// started from; changed is the error when it is not. A refused audit row stores
// nothing, so the previous key stays valid and the caller destroys the new one
// (ADR-112 Amendment 9 rule 1, FIX-AUDIT-OUTAGE-ADMIN-CLI-1 G7). It returns the
// action ("generated" or "rotated") and the event's description.
func storeRecoveryKeyRecord(ctx context.Context, cfg *config.Config, found bool, oldVersion int, oldHash, verifier string, changed error) (action, description string, err error) {
	generation := oldVersion + 1
	action = "rotated"
	if !found {
		action = "generated"
	}
	description = fmt.Sprintf("%s the recovery key (now generation %d, key id %s)", action, generation, recoveryKeyID(verifier))
	eventType := "admin.recovery_key." + action
	err = withUsableStorage(cfg, func(store corestorage.Storage) error {
		return store.WithTransaction(ctx, func(tx corestorage.Storage) error {
			existing, f, err := tx.GetRecoveryKeyRecord(ctx)
			if err != nil {
				return err
			}
			if f != found || (f && (existing.KeyVersion != oldVersion || existing.KeyHash != oldHash)) {
				return changed
			}
			now := time.Now().UTC()
			record := &models.RecoveryKeyRecord{KeyHash: verifier, KeyVersion: generation, CreatedAt: now}
			if found {
				record.RotatedAt = &now
			}
			if err := tx.SetRecoveryKeyRecord(ctx, record); err != nil {
				return err
			}
			ok := true
			// audit-direct-ok: hardcodes ActorType adminActorType ("admin_cli") and never sets UserID --
			// host-side `keyorix-server admin recovery-key rotate`, no network listener (ADR-108 §B), so
			// never machine-identity-typed. Written through the transaction that stores the verifier.
			if err := tx.LogAuditEvent(ctx, &models.AuditEvent{
				EventType:   eventType,
				Description: withLockBypassNote(description),
				Success:     &ok,
				ActorType:   adminActorType,
				EventTime:   now,
			}); err != nil {
				return fmt.Errorf("could not write the %s audit event: %w", eventType, err)
			}
			return nil
		})
	})
	return action, description, err
}

// recoveryKeyStoredAfterError re-reads the stored record after
// storeRecoveryKeyRecord returned an error, before the caller deletes the key it
// delivered (REVIEW-5378-DEEP-1 LOW-2). A commit whose acknowledgement was lost
// (the connection dropped during COMMIT) returns an error although the verifier
// is stored, and deleting the delivered key then destroys the only copy of the
// key that now works. stored is true when the record holds verifier; readErr is
// set when the record could not be read, so the outcome is unknown and the
// delivered key must be kept. A var so a test can fail the read.
var recoveryKeyStoredAfterError = func(cfg *config.Config, verifier string) (stored bool, readErr error) {
	readErr = withUsableStorage(cfg, func(store corestorage.Storage) error {
		rec, found, err := store.GetRecoveryKeyRecord(context.Background())
		if err != nil {
			return err
		}
		stored = found && rec.KeyHash == verifier
		return nil
	})
	return stored, readErr
}

// recoveryKeyOutcomeUnknown is the error of a store whose outcome could not be
// read back: the delivered key (kept, at kept) may be the only working one.
func recoveryKeyOutcomeUnknown(storeErr, readErr error, kept string) error {
	return fmt.Errorf("storing the recovery key reported %w, and reading the record back failed (%v), so it is unknown whether the new key "+
		"was stored: %s was KEPT, it is the only copy of the new key if the store went through. Once the database is reachable, "+
		"run keyorix-server admin recovery-key rotate again and destroy it after that run succeeds", storeErr, readErr, kept)
}

// announceRecoveryKey prints what was done and notifies every admin after a new
// key was stored with its audit event (storeRecoveryKeyRecord). "Fires the same
// admin-notification path as a recovery event" (design §2): a key rotation is
// exactly the kind of event every admin should see, not just recovery itself.
// Best-effort: the key is already stored and recorded.
func announceRecoveryKey(cfg *config.Config, action, description string, version int) {
	fmt.Println(description)
	notifyErr := withUsableStorage(cfg, func(store corestorage.Storage) error {
		notifyAllAdmins(store, "Recovery key "+action,
			fmt.Sprintf("The local admin recovery key was %s on this host (now generation %d). "+
				"If you did not expect this, investigate immediately.", action, version))
		return nil
	})
	if notifyErr != nil {
		fmt.Printf("note: could not notify admins (%v)\n", notifyErr)
	}
}

// --- The recovery-key step of `admin init` and `admin migrate` ---
//
// ADR-108 Amendment 1, T7: once the database has its schema and no recovery
// key exists, the command creates the first one the way
// `admin recovery-key rotate` does. On a terminal (stdin and stdout) it runs the
// key ceremony; with --recovery-key-file or --recipient it delivers the key
// there first and stores it after; with neither and no terminal it creates no
// key and prints nothing about one beyond the rotate command that will. An
// existing key is never replaced: the step prints its generation and key id.

// recoveryKeyFlags say where a new recovery key goes when it is not shown on
// a terminal: a recovery sheet file, or an age recipient (to an output file or
// to stdout). All empty means the key ceremony.
type recoveryKeyFlags struct{ file, recipient, output string }

func (f recoveryKeyFlags) any() bool { return f.file != "" || f.recipient != "" || f.output != "" }

var (
	initRecoveryKeyFlags    recoveryKeyFlags
	migrateRecoveryKeyFlags recoveryKeyFlags
)

// addRecoveryKeyFlags registers rotate's destination flags on init or migrate.
func addRecoveryKeyFlags(cmd *cobra.Command, f *recoveryKeyFlags) {
	fs := cmd.Flags()
	fs.StringVar(&f.file, "recovery-key-file", "",
		`If no recovery key exists yet: write the recovery sheet with the plaintext key to this new file (0600, outside the data directories, never overwritten) instead of running the key ceremony; the way to create the key without a terminal`)
	fs.StringVar(&f.recipient, "recipient", "",
		`If no recovery key exists yet: deliver it only age-encrypted to this age1pq1... or age1... recipient, or to the ssh-ed25519 public key in this file`)
	fs.StringVar(&f.output, "output", "",
		`Write the --recipient-encrypted recovery key to this file (0600, refuses to overwrite) instead of stdout; requires --recipient`)
}

// recoveryKeyNoTerminalHint is how to create a key without a terminal: the
// tail of rotate's no-terminal refusal and of init's and migrate's next step.
const recoveryKeyNoTerminalHint = "Run it on a terminal, or add --recovery-key-file <path> (a 0600 file outside the data directory) " +
	"or --recipient <age1pq1...>."

// containerRecoveryKeyFileHint is the container rule refuseContainerLocalDestination
// enforces, as a next step: the file must be an absolute path in a directory that
// outlives the container.
const containerRecoveryKeyFileHint = "In a container the file must be an absolute path in a mounted host directory, " +
	"for example a USB stick: docker compose run --rm -v /media/usb/keyorix:/recovery backend " +
	"./keyorix-server admin recovery-key rotate --recovery-key-file /recovery/<file name>"

// recoveryKeyNextStep is the rotate step init and migrate print when they
// created no key for want of a terminal.
func recoveryKeyNextStep(inContainer bool) string {
	s := "'keyorix-server admin recovery-key rotate'  create the admin recovery key (no terminal here, so none was created). " +
		recoveryKeyNoTerminalHint
	if inContainer {
		s += " " + containerRecoveryKeyFileHint + "."
	}
	return s
}

// checkRecoveryKeyFlags makes every refusal of the destination flags before
// the config is read, the lock is taken or a key is generated, so a refused
// run changes nothing; name opens the messages ("recovery-key rotate",
// "init", "migrate"). It returns the parsed --recipient, nil without one.
func checkRecoveryKeyFlags(name string, f recoveryKeyFlags, out, errOut io.Writer) (age.Recipient, error) {
	if f.file != "" && (f.recipient != "" || f.output != "") {
		return nil, errors.New(name + ": --recovery-key-file writes the plaintext key to a sheet, " +
			"--recipient and --output write it age-encrypted. Use one of them.")
	}
	if f.output != "" && f.recipient == "" {
		return nil, errors.New("--output requires --recipient: --output never writes the plaintext key to a file; " +
			"for a plaintext recovery sheet use --recovery-key-file <path>")
	}
	// In a container the file the operator names must outlive it, on a TTY too:
	// the key is delivered only there (#5384).
	if err := refuseContainerLocalDestinationFor(name, f.file, f.output); err != nil {
		return nil, err
	}
	if f.recipient == "" {
		return nil, nil
	}
	// --recipient without --output prints the encrypted key: refuse an output
	// that swallows it. A closed stdout is this case too, the Go runtime reopens
	// it on the null device.
	if f.output == "" && outputDiscards(out) {
		return nil, errors.New(name + ": stdout is closed or a device that discards what is written, " +
			"so the encrypted key would be lost. Add --output <file>, or send stdout to a file or a pipe.")
	}
	// Parsed before touching any state: a bad --recipient fails with the old
	// key still valid (F8).
	recipient, err := parseRecoveryKeyRecipient(f.recipient)
	if err != nil {
		return nil, fmt.Errorf("--recipient: %w", err)
	}
	warnIfClassicalRecoveryKeyRecipient(errOut, recipient)
	return recipient, nil
}

// recoveryKeyStep is what the recovery-key step of init or migrate did.
type recoveryKeyStep int

const (
	recoveryKeyNotRun     recoveryKeyStep = iota // the step did not run (PostgreSQL init, a partial init)
	recoveryKeyStored                            // a new key was delivered and stored
	recoveryKeyExists                            // a key was already configured and left alone
	recoveryKeyNoTerminal                        // no terminal and no destination: no key was created
)

// installRecoveryKey is the step itself. The caller holds the exclusive admin
// lock and the database has its schema. A failure leaves no key stored and the
// previous state (no key) in place.
func installRecoveryKey(cfg *config.Config, in io.Reader, out io.Writer, f recoveryKeyFlags, recipient age.Recipient) (recoveryKeyStep, error) {
	var rec *models.RecoveryKeyRecord
	var found bool
	err := withUsableStorage(cfg, func(store corestorage.Storage) error {
		var err error
		rec, found, err = store.GetRecoveryKeyRecord(context.Background())
		return err
	})
	if err != nil {
		return recoveryKeyNotRun, fmt.Errorf("read the recovery-key record: %w", err)
	}
	if found {
		_, _ = fmt.Fprintf(out, "Recovery key: configured (generation %d, key id %s). To replace it: keyorix-server admin recovery-key rotate\n",
			rec.KeyVersion, recoveryKeyID(rec.KeyHash))
		if f.any() {
			_, _ = fmt.Fprintln(out, "note: --recovery-key-file, --recipient and --output were not used: a recovery key exists, and this command never replaces it")
		}
		return recoveryKeyExists, nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	switch {
	case f.file != "" || recipient != nil:
		err = runRecoveryKeyUnattended(ctx, cfg, out, recoveryKeyDelivery{sheetPath: f.file, recipient: recipient, outputPath: f.output})
	case stdinIsTerminal() && outputIsTerminal(out):
		err = runRecoveryKeyCeremony(ctx, cfg, in, out)
	default:
		// Nobody can read the key off a screen: no key, nothing printed. The
		// caller names the rotate command, and the server warns at every start.
		return recoveryKeyNoTerminal, nil
	}
	if err != nil {
		return recoveryKeyNotRun, err
	}
	return recoveryKeyStored, nil
}
