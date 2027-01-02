package admin

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/encryptionops"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
	"github.com/keyorixhq/keyorix/internal/startup"
	"github.com/keyorixhq/keyorix/internal/storage"
)

// Ported near-verbatim from internal/cli/system/validate.go per ADR-108 §B1
// and docs/cli-split-inventory.md §7 PR 11 -- wraps the same
// internal/startup.ValidateStartup the server's own boot path
// (runStartupValidation in server/main.go) runs. Never starts a listener.
var validateFixIssues bool

var validateCmd = &cobra.Command{
	Use:   "validate",
	Short: "Validate config, file permissions, encryption keys, and database",
	Long: `Perform comprehensive validation of the Keyorix system including:
- Configuration file validation
- File permissions and ownership
- Encryption key validation
- Database accessibility
- SQLite only: the file's structure (PRAGMA integrity_check, read-only, after
  reading the file from start to end so the check does not do slow random
  reads). It finds structural damage, not every changed byte in a value.

This performs the same validation that runs on server startup, plus the
integrity check, which the server does not run at start.

--integrity-only runs just the integrity check, without the admin lock, so it
can be run while the server is running. It never writes the database.

--decrypt-secrets also decrypts every stored secret version with the current
key and lists the ones that fail by id, never a value. It writes nothing. It
needs the master passphrase (--passphrase-fd/-file/-stdin or
KEYORIX_MASTER_PASSWORD).

Exit codes: 0 on success, 1 on any failure (see the printed error message).`,
	RunE: runAdminValidate,
}

func init() {
	validateCmd.Flags().BoolVar(&validateFixIssues, "fix", false, "Attempt to fix file-permission issues automatically")
}

func runAdminValidate(cmd *cobra.Command, args []string) error { // NOSONAR -- cognitive complexity 16, suppress go:S3776
	configPath := configPathFlag
	if configPath == "" {
		configPath = config.ResolvedPath("")
	}

	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		fmt.Printf("Config file not found: %s\n", configPath)
		fmt.Println("Run 'keyorix-server admin init' to create the configuration")
		return fmt.Errorf("config file not found")
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}
	if cfg.Storage.Type == "" {
		cfg.Storage.Type = "local"
	}
	if validateIntegrityOnly {
		return runAdminValidateIntegrityOnly(cfg)
	}
	if !validateDecryptSecrets && passphraseSourceGiven(validatePassphraseSource) {
		return fmt.Errorf("--passphrase-fd, --passphrase-file and --passphrase-stdin are only used with --decrypt-secrets")
	}
	// A streamed passphrase before the database lock (ADMIN-ORDER-TAILS-1): a
	// prompt or a --passphrase-stdin pipe that has not reached EOF must not wait
	// while this command holds the lock the server needs to start.
	var passphrase []byte
	if validateDecryptSecrets && decryptSecretsNotChecked(cfg) == "" {
		passphrase, err = resolveValidatePassphrase(cfg)
		if err != nil {
			fmt.Print(decryptTitle + ": FAILED, the master passphrase could not be read\n")
			return err
		}
		defer crypto.WipeBytes(passphrase)
	}
	lock, err := acquireDatabaseLock(cfg)
	if err != nil {
		return err
	}
	defer lock.Release() //nolint:errcheck

	// --posture reports ADR-112 secure-baseline deviations instead of running
	// the ordinary config/permissions/encryption/database validation below —
	// a distinct report shape (named deviations + exit code), not an addition
	// to the one above.
	if postureFlag {
		return runAdminValidatePosture(cfg, configPath)
	}

	fmt.Println("Validating Keyorix System")
	fmt.Println("=========================")

	// fixIssues (--fix) is read here and forwarded explicitly, so the flag
	// actually drives remediation instead of silently depending on the
	// Security.AutoFixFilePermissions field read from the same config file
	// being validated (mirrors the CLI command's own comment).
	result, err := startup.ValidateStartup(configPath, validateFixIssues)
	if err != nil {
		fmt.Printf("Validation failed: %v\n", err)
		if result != nil {
			startup.PrintValidationResult(result)
		}
		return err
	}

	// The schema check runs before the result block so a refusal turns the
	// summary into "Some validations failed" instead of printing "All
	// validations passed!" ahead of a FAILED line.
	schemaReport, schemaErr := schemaEpochCheck(cfg)
	if schemaErr != nil {
		result.DatabaseOK = false
		result.Errors = append(result.Errors, schemaErr.Error())
	}
	// The integrity check runs here for the same reason: damage turns the
	// summary into a failure before it is printed.
	integrityReport, integrityErr := databaseIntegrityCheck(validateContext(cmd), cfg)
	if integrityErr != nil {
		result.DatabaseOK = false
		result.Errors = append(result.Errors, integrityErr.Error())
	}
	startup.PrintValidationResult(result)
	fmt.Print(schemaReport)
	fmt.Print(integrityReport)
	if schemaErr != nil {
		if validateDecryptSecrets {
			fmt.Print(decryptTitle + ": NOT CHECKED (the schema check above failed)\n")
		}
		return schemaErr
	}
	if integrityErr != nil {
		if validateDecryptSecrets {
			fmt.Print(decryptTitle + ": NOT CHECKED (the integrity check above failed)\n")
		}
		return integrityErr
	}
	if validateDecryptSecrets {
		decryptReport, decryptErr := decryptSecretsCheck(cfg, passphrase)
		fmt.Print(decryptReport)
		if decryptErr != nil {
			return decryptErr
		}
	}

	if line := auditAnchorPublicationLine(cfg); line != "" {
		fmt.Println("\n" + line)
	}

	printSSOProbeFindings(cfg)

	if recs := validateRecommendations(result); len(recs) > 0 {
		fmt.Println("\nRecommendations:")
		for _, r := range recs {
			fmt.Println("   • " + r)
		}
	}

	return nil
}

// reportSchemaEpochCheck runs the schema epoch and compatibility-floor check the
// server runs at start (storage.CheckSchemaEpochAtStart), when the database can be
// reached, and fails with the server's own message when it refuses. It never
// migrates or writes. A database that cannot be reached is printed as NOT CHECKED
// with the reason, never as passed, and does not change the exit code: a first
// install has no database yet, and the server creates it.
func reportSchemaEpochCheck(cfg *config.Config) error {
	report, err := schemaEpochCheck(cfg)
	fmt.Print(report)
	return err
}

// schemaEpochCheck is reportSchemaEpochCheck without the printing: it returns the
// text to print and the refusal, so the caller can print the result block after it.
func schemaEpochCheck(cfg *config.Config) (string, error) {
	db, notChecked := openForSchemaEpochCheck(cfg)
	if db == nil {
		return fmt.Sprintf("\nSchema epoch and compatibility floor: NOT CHECKED (%s)\n"+
			"The server runs this check at start; this validation did not, so it says nothing about it.\n", notChecked), nil
	}
	defer closeGormDB(db)
	if err := storage.CheckSchemaEpochAtStart(db); err != nil {
		return "\nSchema epoch and compatibility floor: FAILED, the server would refuse to start on this database\n", err
	}
	return "\nSchema epoch and compatibility floor: OK (the check the server runs at start; nothing was migrated or written)\n", nil
}

// openForSchemaEpochCheck opens the configured database without creating it. It
// returns the reason the check could not be made when it cannot.
func openForSchemaEpochCheck(cfg *config.Config) (*gorm.DB, string) {
	switch cfg.Storage.Type {
	case "remote":
		return nil, "storage.type is remote: there is no local database to open"
	case "postgres", "postgresql":
	default:
		file, isRealFile := sqlitepath.DatabaseFile(sqliteDBPath(cfg))
		if !isRealFile {
			return nil, "storage.database.path is an in-memory database: nothing persists to check"
		}
		if _, err := os.Stat(file); err != nil {
			return nil, fmt.Sprintf("the database file %s cannot be read: %v; the server creates it on first start", file, err)
		}
	}
	db, err := storage.OpenGormDB(cfg)
	if err != nil {
		return nil, fmt.Sprintf("the database cannot be opened: %v", err)
	}
	return db, ""
}

// validateRecommendations returns only recommendations tied to a finding in
// result (#2940): a healthy install used to be told to re-run
// "init --overwrite-existing" and "migrate" after "All validations passed!".
func validateRecommendations(result *startup.ValidationResult) []string {
	var recs []string
	if len(result.Errors) > 0 {
		recs = append(recs, "Fix the errors listed above before starting the system")
	}
	for _, warning := range result.Warnings {
		if warning == "File permission checks are disabled" {
			recs = append(recs,
				"Consider enabling file permission checks for better security",
				"Run 'keyorix-server admin audit' to check file permissions")
		}
		if warning == "Encryption is disabled" {
			recs = append(recs, "Consider enabling encryption for sensitive data protection")
		}
	}
	return recs
}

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
		validateCmd.Flags(), &validatePassphraseSource, "", "master passphrase (only with --decrypt-secrets)")
	validateCmd.MarkFlagsMutuallyExclusive(fdFlag, fileFlag, stdinFlag)
}

const decryptTitle = "\nStored secret versions decrypt with the current key"

// passphraseSourceGiven reports whether one of the passphrase flags was passed.
func passphraseSourceGiven(src crypto.PassphraseSource) bool {
	return src.FDSet || src.FilePath != "" || src.Stdin
}

// decryptSecretsNotChecked returns why the decrypt pass has nothing to do on
// cfg without opening anything, or "". runAdminValidate asks it before the
// database lock, so a setup that needs no passphrase is never prompted for one.
func decryptSecretsNotChecked(cfg *config.Config) string {
	if !cfg.Storage.Encryption.Enabled {
		return "encryption is disabled, so values are stored unencrypted"
	}
	if cfg.Storage.Type == "remote" {
		return "storage.type is remote: there is no local database to open"
	}
	return ""
}

// resolveValidatePassphrase reads the master passphrase into a slice the
// caller wipes.
func resolveValidatePassphrase(cfg *config.Config) ([]byte, error) {
	passphrase, err := encryptionops.MasterPassphrase(cfg, validatePassphraseSource)
	if err != nil {
		return nil, err
	}
	return []byte(passphrase), nil
}

// decryptSecretsCheck returns the text to print and an error when a secret
// version does not decrypt or the pass could not run. A database or an
// encryption setup that leaves nothing to decrypt is NOT CHECKED, not passed.
// passphrase was resolved by the caller before it took the database lock.
func decryptSecretsCheck(cfg *config.Config, passphrase []byte) (string, error) {
	if reason := decryptSecretsNotChecked(cfg); reason != "" {
		return fmt.Sprintf("%s: NOT CHECKED (%s)\n", decryptTitle, reason), nil
	}
	db, notChecked := openForSchemaEpochCheck(cfg)
	if db == nil {
		return fmt.Sprintf("%s: NOT CHECKED (%s)\n", decryptTitle, notChecked), nil
	}
	defer closeGormDB(db)

	baseDir, _ := os.Getwd()
	service, err := encryptionops.InitLocalKeyOpService(cfg, baseDir, string(passphrase), false)
	if err != nil {
		return decryptTitle + ": FAILED, the encryption key could not be loaded\n", err
	}
	defer service.Shutdown()

	// rep is a struct value, never nil; on an error it counts the rows read before it.
	rep, err := service.VerifyStoredSecretVersions(context.Background(), db, validateDecryptMaxListed) // nosemgrep: trailofbits.go.invalid-usage-of-modified-variable.invalid-usage-of-modified-variable -- rep is a value type (no nil dereference); its partial row count is reported on purpose
	if err != nil {
		return fmt.Sprintf("%s: FAILED, stopped after %d rows: the table could not be read\n", decryptTitle, rep.Rows), err
	}
	return formatDecryptReport(decryptTitle, rep)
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
