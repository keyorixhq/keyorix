package admin

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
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
		return schemaErr
	}
	if integrityErr != nil {
		return integrityErr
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
