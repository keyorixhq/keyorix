// recovery_key_unattended.go is `admin recovery-key rotate` without the key
// ceremony (ADR-108 Amendment 1, "Without a terminal"): the operator named
// where the new key goes, a recovery sheet file (--recovery-key-file) or an age
// recipient (--recipient, with or without --output). The rule of the ceremony
// holds here too: the key is delivered first and the verifier stored after, so
// a failed delivery leaves the previous key valid.
package admin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"filippo.io/age"

	"github.com/keyorixhq/keyorix/internal/config"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
)

// recoveryKeyDelivery is where an unattended rotate puts the new key: the
// plaintext sheet at sheetPath, or the key age-encrypted to recipient, in
// outputPath or (outputPath empty) on the command's output.
type recoveryKeyDelivery struct {
	sheetPath  string
	recipient  age.Recipient
	outputPath string
}

// refuseContainerLocalDestination applies the ceremony's container rule to the
// file an unattended rotate writes the key to (--recovery-key-file, or --output
// with --recipient): in a container or pod it must be an absolute path in a
// directory that outlives the container. It runs before the config is read and
// before a key is generated, so a refusal changes nothing.
func refuseContainerLocalDestination(sheetFile, outputFile string) error {
	return refuseContainerLocalDestinationFor("recovery-key rotate", sheetFile, outputFile)
}

// refuseContainerLocalDestinationFor is refuseContainerLocalDestination for the
// command name opens the message with (init and migrate take the same flags).
func refuseContainerLocalDestinationFor(name, sheetFile, outputFile string) error {
	flag, path := "--recovery-key-file", sheetFile
	if path == "" {
		flag, path = "--output", outputFile
	}
	if path == "" || !ceremonyInContainer() {
		return nil
	}
	if err := containerSheetPathAllowed(path); err != nil {
		return fmt.Errorf("%s %s: %s (nothing was changed: no key was generated)", name, flag, containerSheetRefusal(err))
	}
	return nil
}

// groupedRecoveryKey is key in the form an operator types it: groups of
// recoverykey.GroupSize symbols joined by dashes. The caller wipes the result.
func groupedRecoveryKey(key []byte) []byte {
	g := make([]byte, 0, len(key)+len(key)/recoverykey.GroupSize)
	for i, b := range key {
		if i > 0 && i%recoverykey.GroupSize == 0 {
			g = append(g, '-')
		}
		g = append(g, b)
	}
	return g
}

// runRecoveryKeyUnattended generates a key, delivers it as d says, and only
// then stores the verifier with its audit event (one transaction) and notifies
// the admins. Any failure or signal before the store, a refused audit row
// included, leaves the stored key as it was and removes the file this run wrote. The caller holds the exclusive admin lock.
// Not covered: a kill -9 or power loss between the delivery and the store
// leaves a file holding a key that was never activated.
func runRecoveryKeyUnattended(ctx context.Context, cfg *config.Config, out io.Writer, d recoveryKeyDelivery) error {
	var found bool
	var oldVersion int
	var oldHash string
	err := withUsableStorage(cfg, func(store corestorage.Storage) error {
		existing, f, err := store.GetRecoveryKeyRecord(ctx)
		if err != nil {
			return err
		}
		found = f
		if f {
			oldVersion, oldHash = existing.KeyVersion, existing.KeyHash
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("read existing recovery-key record: %w", err)
	}

	key, err := generateRecoveryKeySymbols()
	if err != nil {
		return fmt.Errorf("generate recovery key: %w", err)
	}
	defer clear(key)
	verifier := recoverykey.HashNormalized(key)
	keyID, generation := recoveryKeyID(verifier), oldVersion+1

	written, err := d.deliver(cfg, out, key, keyID, generation)
	// discard removes the file of a key that is not going to be stored.
	discard := func(cause error) error {
		if written == "" {
			if d.recipient != nil {
				return fmt.Errorf("%w; the encrypted key printed above is not valid: destroy it", cause)
			}
			return cause
		}
		if rerr := os.Remove(written); rerr != nil && !os.IsNotExist(rerr) {
			return fmt.Errorf("%w; and %s could not be deleted (%v): destroy it, it holds a key that was never activated", cause, written, rerr)
		}
		return fmt.Errorf("%w; %s was deleted", cause, written)
	}
	if err != nil {
		return fmt.Errorf("recovery key NOT stored, the previous key, if any, still works: %w", err)
	}
	if ctx.Err() != nil {
		return newExitCodeError(130, discard(errors.New("interrupted: recovery key NOT stored, the previous key, if any, still works")))
	}

	// The key is delivered: from here a signal must not leave it delivered but
	// unstored, so the write no longer listens to ctx.
	storeCtx := context.WithoutCancel(ctx)
	action, description, err := storeRecoveryKeyRecord(storeCtx, cfg, found, oldVersion, oldHash, verifier,
		errors.New("the stored recovery key changed while this command ran"))
	if err != nil {
		// Re-read before discarding: a lost commit acknowledgement must not
		// delete the only copy of the key now stored (REVIEW-5378-DEEP-1 LOW-2).
		stored, readErr := recoveryKeyStoredAfterError(cfg, verifier)
		switch {
		case readErr != nil:
			kept := written
			if kept == "" {
				kept = "the encrypted key printed above"
			}
			return recoveryKeyOutcomeUnknown(err, readErr, kept)
		case !stored:
			return discard(fmt.Errorf("recovery key NOT stored, the previous key, if any, still works: %w", err))
		}
		// storeRecoveryKeyRecord returns action and description with its error.
		_, _ = fmt.Fprintf(out, "note: storing the recovery key reported an error (%v), but the stored record holds the new key: it is stored.\n", err)
	}

	// The key is stored and delivered; a failed status line changes neither.
	switch {
	case d.sheetPath != "":
		_, _ = fmt.Fprintf(out, "Recovery key stored (key id %s, generation %d). Recovery sheet: %s\n", keyID, generation, written)
	case written != "":
		_, _ = fmt.Fprintf(out, "Recovery key stored (key id %s, generation %d). Age-encrypted key: %s (mode 0600)\n", keyID, generation, written)
	default:
		_, _ = fmt.Fprintf(out, "Recovery key stored (key id %s, generation %d).\n", keyID, generation)
	}
	if d.sheetPath == "" && usesLocalKEKFile(cfg) {
		_, _ = fmt.Fprintln(out, recoveryKeyLocalKEKLine) // the sheet carries this line itself
	}
	announceRecoveryKey(cfg, action, description, generation)
	return nil
}

// deliver puts key where d says and returns the path of the file it wrote, ""
// when the encrypted key went to out. On an error nothing is left behind.
func (d recoveryKeyDelivery) deliver(cfg *config.Config, out io.Writer, key []byte, keyID string, generation int) (string, error) {
	if d.sheetPath != "" {
		content, err := recoverySheetContent(newRecoverySheetMeta(cfg), key, keyID, generation, usesLocalKEKFile(cfg))
		if err != nil {
			return "", fmt.Errorf("--recovery-key-file: %w", err)
		}
		defer clear(content)
		path, err := writeRecoverySheet(d.sheetPath, recoverySheetDataDirs(cfg), content)
		if err != nil {
			return "", fmt.Errorf("--recovery-key-file: %w", err)
		}
		return path, nil
	}

	grouped := groupedRecoveryKey(key)
	defer clear(grouped)
	encrypted, err := encryptRecoveryKeyForRecipient(grouped, d.recipient)
	if err != nil {
		return "", fmt.Errorf("encrypt recovery key for --recipient: %w", err)
	}
	if d.outputPath != "" {
		f, err := reserveRecoveryKeyOutputFile(d.outputPath)
		if err != nil {
			return "", fmt.Errorf("--output: %w", err)
		}
		if err := finishRecoveryKeyOutputFile(f, d.outputPath, encrypted); err != nil {
			_ = os.Remove(d.outputPath)
			return "", fmt.Errorf("--output: %w", err)
		}
		return d.outputPath, nil
	}
	// Written before the key is stored, and the write is checked: a closed or
	// broken output ends the run here with the previous key still valid.
	_, err = fmt.Fprintf(out, "=====================================================================\n"+
		"  RECORD THIS ENCRYPTED KEY NOW -- it is shown exactly once. Decrypt\n"+
		"  with: age -d -i <identity file> <this output>\n\n%s"+
		"=====================================================================\n", encrypted)
	if err != nil {
		return "", fmt.Errorf("write the encrypted key to the output: %w", err)
	}
	return "", nil
}
