// recovery_key_install.go is the recovery-key step of `admin init` and
// `admin migrate` (ADR-108 Amendment 1, T7): once the database has its schema
// and no recovery key exists, the command creates the first one the way
// `admin recovery-key rotate` does. On a terminal (stdin and stdout) it runs the
// key ceremony; with --recovery-key-file or --recipient it delivers the key
// there first and stores it after; with neither and no terminal it creates no
// key and prints nothing about one beyond the rotate command that will. An
// existing key is never replaced: the step prints its generation and key id.
package admin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"filippo.io/age"
	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/internal/config"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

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
