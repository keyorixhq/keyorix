package admin

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/keyfiles"
	"github.com/keyorixhq/keyorix/internal/servercert"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/upgradegrace"
	"github.com/keyorixhq/keyorix/internal/version"
	"github.com/spf13/cobra"
	"gorm.io/gorm"
)

// diagnose is NEW (not a port): it runs the checks the server's own boot
// path would run -- config parse, KEK/passphrase access, database open,
// migration state -- and reports exactly which one fails and why, without
// starting a listener. `admin validate` (internal/startup.ValidateStartup)
// checks that key FILES exist at the right size/mode; it does not attempt
// to actually decrypt with them, and it does not compare the database's
// schema epoch against this binary's. diagnose goes further on both, since
// "the server can't start" (ADR-108 §B1) is often exactly a passphrase that
// no longer decrypts the DEK, or a database migrated by a different binary
// version -- neither of which `validate` alone would catch.
var diagnosePassphraseSource crypto.PassphraseSource

var diagnoseCmd = &cobra.Command{
	Use:   "diagnose",
	Short: "Run the startup checks the server would run, and report which one fails",
	Long: `Runs, in order, the same checks server startup depends on: config parse,
the startup validation (file modes, key files, database file; read-only,
security.auto_fix_file_permissions is not applied), the listener transport rules (cleartext on the network, certificate names),
the TLS certificate the listeners would serve, encryption key (KEK/passphrase)
access, database open, and migration state -- reporting exactly which check
fails and why, without starting a listener.

Exit codes: 0 if every check reports [ OK ] or [WARN], 1 if any check
reports [FAIL] (see the printed error message). A [WARN] (e.g. "not yet
migrated") does NOT fail the command -- only a [FAIL] does. [INFO] lines
(the TLS certificate's source and fingerprint) are facts, not results.`,
	RunE: runAdminDiagnose,
}

func init() {
	registerPassphraseFlags(diagnoseCmd, &diagnosePassphraseSource)
}

func runAdminDiagnose(cmd *cobra.Command, args []string) error { // NOSONAR -- cognitive complexity 16, suppress go:S3776
	fmt.Println("Keyorix Server Admin: diagnose")
	fmt.Println("===============================")

	cfg, err := diagnoseConfigParse()
	if err != nil {
		fmt.Printf("[FAIL] config parse: %v\n", err)
		return fmt.Errorf("config parse: %w", err)
	}
	fmt.Println("[ OK ] config parse and schema validation")

	// Before the key lock and the key checks: an interrupted rotation is also what
	// can make those fail, and this line is the one that explains the backups.
	diagnoseBackupRefusal(cfg)

	// Boot's startup validation first, as boot runs it, and before any line below
	// opens the database (which tightens a local database file's mode).
	startupErr := diagnoseStartupValidation(cfg)

	// The listener refusals and the certificate need no database: reported first,
	// and a refusal fails the command at the end so the checks below are still shown.
	transportErr := diagnoseTransport(cfg)
	tlsErr := diagnoseTLS(cfg)
	bootErr := diagnoseBootRefusals(cfg)
	diagnoseReportSkips()

	// A streamed passphrase before the database lock (ADMIN-ORDER-TAILS-1).
	passphrase := &passphraseOnce{src: diagnosePassphraseSource}
	defer passphrase.wipe()
	if err := passphrase.preloadStream(cfg); err != nil {
		return err
	}
	lock, err := acquireDatabaseLock(cfg)
	if err != nil {
		return err
	}
	defer lock.Release() //nolint:errcheck

	if cfg.Storage.Encryption.Enabled {
		if err := diagnoseEncryptionWith(cfg, passphrase.resolve); err != nil {
			fmt.Printf("[FAIL] KEK/passphrase access: %v\n", err)
			return fmt.Errorf("KEK/passphrase access: %w", err)
		}
		fmt.Println("[ OK ] KEK/passphrase access (encryption key derived and verified)")
	} else {
		fmt.Println("[SKIP] KEK/passphrase access (storage.encryption.enabled is false)")
	}

	db, err := storage.OpenGormDB(cfg)
	if err != nil {
		fmt.Printf("[FAIL] database open: %v\n", err)
		return fmt.Errorf("database open: %w", err)
	}
	defer closeGormDB(db)
	fmt.Println("[ OK ] database open")

	upToDate, detail, err := storage.InspectMigrationState(db)
	if err != nil {
		fmt.Printf("[FAIL] migration state: %v\n", err)
		return fmt.Errorf("migration state: %w", err)
	}
	if upToDate {
		fmt.Printf("[ OK ] migration state: %s\n", detail)
	} else {
		fmt.Printf("[WARN] migration state: %s\n", detail)
	}

	diagnoseRecoveryKey(db, cfg)

	if startupErr != nil || transportErr != nil || tlsErr != nil || bootErr != nil {
		if startupErr != nil {
			fmt.Println("\nThe server would refuse to start on its startup validation (see the [FAIL] startup validation line above).")
		}
		if bootErr != nil {
			fmt.Println("\nThe server would refuse to start on the [FAIL] lines above (the same refusals its boot path runs before it opens a listener).")
		}
		if transportErr != nil {
			fmt.Println("\nThe server would refuse to start on its transport security (see the [FAIL] transport security line above).")
		}
		if tlsErr != nil {
			fmt.Println("\nThe server would refuse to start on its TLS certificate (see the [FAIL] tls lines above).")
		}
		return errors.Join(startupErr, transportErr, tlsErr, bootErr)
	}
	fmt.Println("\nAll startup checks that can fail this server's boot passed.")
	if !upToDate {
		fmt.Println("The database schema is behind this binary; run `keyorix-server admin migrate` before starting.")
	}
	return nil
}

// diagnoseBackupRefusal reports, non-fatally, that `admin backup` would be
// refused because a key-rotation staging file is present (#4105). It runs the
// backup's own check (refusePendingKeyRotation), read-only, so the line and the
// refusal cannot disagree, and prints the refusal's path and safe-removal steps.
// A [WARN]: it does not stop the server from starting, only backups.
func diagnoseBackupRefusal(cfg *config.Config) {
	err := refusePendingKeyRotation(cfg)
	if err == nil {
		return
	}
	r, ok := errors.AsType[*pendingRotationRefusal](err)
	if !ok {
		fmt.Printf("[WARN] backups would be refused: %v\n", err)
		return
	}
	fmt.Printf("[WARN] backups would be refused: staging file present (%s). %s\n", strings.Join(r.paths, ", "), r.msg)
	if r.dek {
		fmt.Println("       the DEK's .pending file: never delete by hand; recover with rotate-kek recovery " +
			"(docs/operator/key-rotation-runbook.md, \"Interrupted rotate-kek or migrate-provider\")")
	}
}

// diagnoseRecoveryKey reports, non-fatally, whether `recover-admin` is
// currently usable on this install (F6, recovery-key visibility). Skipped
// entirely in keyless mode -- recover-admin does not check a key there, so
// its absence is not a problem to warn about. Never fails the command: a
// missing recovery key does not stop the SERVER from starting, only
// `recover-admin` from working, so this is a [WARN] like migration state,
// not a [FAIL].
func diagnoseRecoveryKey(db *gorm.DB, cfg *config.Config) {
	if cfg.Security.RecoverAdmin.KeylessMode {
		fmt.Println("[SKIP] recovery key (security.recover_admin.insecure_keyless_admin_recovery is enabled)")
		return
	}
	var rec models.RecoveryKeyRecord
	err := db.Where("id = ?", 1).Take(&rec).Error
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		fmt.Println("[WARN] recovery key not configured — recover-admin is unusable. " +
			"Run `keyorix-server admin recovery-key rotate` (see docs/SELF_HOSTING.md).")
	case err != nil:
		fmt.Printf("[WARN] recovery key: could not check (%v)\n", err)
	default:
		if id := recoveryKeyID(rec.KeyHash); id != "" {
			fmt.Printf("[ OK ] recovery key configured (generation %d, key id %s)\n", rec.KeyVersion, id)
		} else {
			fmt.Printf("[ OK ] recovery key configured (generation %d)\n", rec.KeyVersion)
		}
	}
}

// diagnoseBuildVersion is the release this binary is; replaced in tests.
var diagnoseBuildVersion = func() string { return version.Version }

// diagnoseTransport runs the listener refusals boot runs before any listener
// binds (server/main.go: enforceCleartextRule): cleartext on an address other
// than loopback outside server.certificates.source: proxy, and loopback-only
// certificate names on a network bind. It calls servercert.JudgeCleartextRule,
// the function boot and posture call, so the line carries boot's own text; the
// upgrade grace period (an existing install, marker absent, release below
// servercert.CleartextGraceEndsRelease) is read from the database the same way
// (internal/upgradegrace) and prints as [WARN] with boot's warning text.
// Read-only: it opens no listener and writes no marker.
func diagnoseTransport(cfg *config.Config) error {
	// Boot runs checkTransportTLSPosture first (cipher names, require_transport_tls),
	// then the cleartext rule; both print under boot's "transport security" label.
	postureErr := CheckTransportTLSPosture(cfg)
	if postureErr != nil {
		fmt.Printf("[FAIL] transport security: %v\n", postureErr)
	}
	v := servercert.JudgeCleartextRule(cfg, diagnoseBuildVersion(), func() (bool, string) {
		st := upgradegrace.Inspect(cfg)
		return st.Grace(st.CleartextMarker)
	})
	if v.Info != "" {
		fmt.Printf("[INFO] transport security: %s\n", v.Info)
	}
	switch {
	case v.Softened:
		fmt.Printf("[WARN] transport security: %s\n", v.Warning)
	case v.Refusal != nil:
		fmt.Printf("[FAIL] transport security: %v\n", v.Refusal)
		return fmt.Errorf("transport security: %w", errors.Join(postureErr, v.Refusal))
	case postureErr == nil:
		fmt.Println("[ OK ] transport security (TLS settings, cleartext rule, certificate names)")
	}
	if postureErr != nil {
		return fmt.Errorf("transport security: %w", postureErr)
	}
	return nil
}

func diagnoseConfigParse() (*config.Config, error) {
	cfg, err := config.Load(configPathFlag)
	if err != nil {
		return nil, err
	}
	if cfg.Storage.Type == "" {
		cfg.Storage.Type = "local"
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// requireKeyFilesPresent fails, naming each absolute path, when a key file the
// configuration requires is not on disk. Read-only: it only stats. Only "does
// not exist" is reported here; a path that cannot be statted for another reason
// (permission denied, say) is left to the KEK check below, which reads the file
// and fails with that error. This differs from keyfiles.InspectKeySet (the
// first-boot gate), which counts any stat error as missing.
//
// Every admin command that only reads the keys runs it before the key lock
// and Initialize, both of which create files (Initialize generates a salt, a
// DEK or a KMS-wrapped KEK that is missing); what names the command.
func requireKeyFilesPresent(enc *config.EncryptionConfig, what string) error {
	return requireKeyFilesPresentIn(enc, ".", what)
}

// requireKeyFilesPresentIn is requireKeyFilesPresent with relative key paths
// resolved against baseDir.
func requireKeyFilesPresentIn(enc *config.EncryptionConfig, baseDir, what string) error {
	paths, err := keyfiles.RequiredKeyFilePaths(enc, baseDir)
	if err != nil {
		return fmt.Errorf("encryption key paths: %w", err)
	}
	var missing []string
	for _, p := range paths {
		if _, serr := os.Stat(p); errors.Is(serr, fs.ErrNotExist) {
			if abs, aerr := filepath.Abs(p); aerr == nil {
				p = abs
			}
			missing = append(missing, "key file "+p+" does not exist")
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("%s. %s is read-only on the keys and does not create them; "+
		"`keyorix-server admin encryption init` creates the keys of a new install (relative key paths are resolved against the current directory)",
		strings.Join(missing, "; "), what)
}

// diagnoseEncryption attempts a REAL KEK derivation (not just a file-exists
// check) under the same exclusive DEK lock the server itself acquires at
// startup, released immediately after. This is deliberately more thorough
// than `admin validate`'s validateEncryption, which only stats the salt/DEK
// files for existence and size.
func diagnoseEncryption(cfg *config.Config) error {
	return diagnoseEncryptionWith(cfg, passphraseFrom(diagnosePassphraseSource))
}

func diagnoseEncryptionWith(cfg *config.Config, resolve masterPassphrase) error {
	providerType := cfg.Storage.Encryption.KeyProvider.Type
	var passphrase string
	if providerType == "" || providerType == "password" {
		passphraseBytes, err := resolve()
		if err != nil {
			return fmt.Errorf("no master passphrase available (%w); set KEYORIX_MASTER_PASSWORD, pass --passphrase-fd/--passphrase-file/--passphrase-stdin, or configure storage.encryption.key_provider (file/env/aws-kms)", err)
		}
		defer crypto.WipeBytes(passphraseBytes)
		passphrase = string(passphraseBytes)
	}

	// Before anything that can write: the lock file below and Initialize (which
	// generates a salt and a DEK when none exist) both create files, and a
	// diagnose command must not.
	if err := requireKeyFilesPresent(&cfg.Storage.Encryption, "diagnose"); err != nil {
		return err
	}

	svc := encryption.NewService(&cfg.Storage.Encryption, ".")
	if err := svc.AcquireExclusiveKeyLock(); err != nil {
		return fmt.Errorf("failed to acquire the encryption key lock: %w", encryption.WithLockContentionHint(err, "another process (a live server, or a concurrent rotation) is using this key directory"))
	}
	defer svc.Shutdown()

	if err := svc.Initialize(passphrase); err != nil {
		return fmt.Errorf("failed to derive/verify the KEK: %w", err)
	}
	return nil
}
