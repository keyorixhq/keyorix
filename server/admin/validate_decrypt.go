package admin

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/encryptionops"
)

// `admin validate --decrypt-secrets` (DB-INTEGRITY-1 item 3): decrypt every
// stored secret version with the current DEK and name the ones that do not
// open, by id only. encryption.VerifyStoredSecretVersions does the work; this
// file loads the key and the database the way the read-only key commands do
// (encryptionops.InitLocalKeyOpService with createKeys=false, so no key file
// is ever created) and prints the result.

var (
	validateDecryptSecrets   bool
	validatePassphraseSource crypto.PassphraseSource
)

// validateDecryptMaxListed caps the ids printed; the count is always whole.
const validateDecryptMaxListed = 50

func init() {
	validateCmd.Flags().BoolVar(&validateDecryptSecrets, "decrypt-secrets", false,
		"Also decrypt every stored secret version with the current key and list the ids that fail (never a value)")
	fdFlag, fileFlag, stdinFlag := crypto.RegisterPassphraseFlags(
		validateCmd.Flags(), &validatePassphraseSource, "", "master passphrase (with --decrypt-secrets)")
	validateCmd.MarkFlagsMutuallyExclusive(fdFlag, fileFlag, stdinFlag)
}

// decryptSecretsCheck returns the text to print and an error when a secret
// version does not decrypt or the pass could not run. A database or an
// encryption setup that leaves nothing to decrypt is NOT CHECKED, not passed.
func decryptSecretsCheck(cfg *config.Config) (string, error) {
	const title = "\nStored secret versions decrypt with the current key"
	if !cfg.Storage.Encryption.Enabled {
		return title + ": NOT CHECKED (encryption is disabled, so values are stored unencrypted)\n", nil
	}
	db, notChecked := openForSchemaEpochCheck(cfg)
	if db == nil {
		return fmt.Sprintf("%s: NOT CHECKED (%s)\n", title, notChecked), nil
	}
	defer closeGormDB(db)

	passphrase, err := encryptionops.MasterPassphrase(cfg, validatePassphraseSource)
	if err != nil {
		return title + ": FAILED, the master passphrase could not be read\n", err
	}
	baseDir, _ := os.Getwd()
	service, err := encryptionops.InitLocalKeyOpService(cfg, baseDir, passphrase, false)
	if err != nil {
		return title + ": FAILED, the encryption key could not be loaded\n", err
	}
	defer service.Shutdown()

	rep, err := service.VerifyStoredSecretVersions(context.Background(), db, validateDecryptMaxListed)
	if err != nil {
		return fmt.Sprintf("%s: FAILED, stopped after %d rows: the table could not be read\n", title, rep.Rows), err
	}
	return formatDecryptReport(title, rep)
}

func formatDecryptReport(title string, rep encryption.SecretVersionsReport) (string, error) {
	if rep.Failed == 0 {
		return fmt.Sprintf("%s: OK (%d of %d decrypted; nothing was written)\n", title, rep.Decrypted, rep.Rows), nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: FAILED, %d of %d do not open (ids only, never values):\n", title, rep.Failed, rep.Rows)
	for _, f := range rep.Failures {
		fmt.Fprintf(&b, "   secret_versions id=%d secret=%d version=%d: %s\n", f.ID, f.SecretNodeID, f.Version, f.Reason)
	}
	if rep.Failed > len(rep.Failures) {
		fmt.Fprintf(&b, "   ... and %d more\n", rep.Failed-len(rep.Failures))
	}
	b.WriteString("A read of these versions fails. If the key is the right one, restore them from a backup; " +
		"if every version fails, the loaded dek.key is probably not the one this database was written under.\n")
	return b.String(), fmt.Errorf("%d secret version(s) do not decrypt with the current key", rep.Failed)
}
