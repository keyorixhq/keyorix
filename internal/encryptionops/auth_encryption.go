// auth_encryption.go — the testable core of `encryption auth-encryption
// status/enable/rotate/migrate/validate`.
package encryptionops

import (
	"fmt"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/restorejournal"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"gorm.io/gorm"
)

// requireAuthEncryptionEnabled refuses an auth-encryption command that encrypts,
// decrypts or vouches for encrypted rows while storage.encryption.enabled is
// false. AuthEncryption passes bytes through unchanged when encryption is
// disabled, so migrate wrote plaintext into encrypted_token and reported it
// migrated, validate "decrypted" that plaintext and reported every check passed,
// and enable --force reported success while nothing was enabled
// (REVIEW-ENCRYPTIONOPS-1 F1).
func requireAuthEncryptionEnabled(cfg *config.Config, what string) error {
	if cfg.Storage.Encryption.Enabled {
		return nil
	}
	return fmt.Errorf("encryption is disabled in configuration (storage.encryption.enabled: false): auth-encryption %s has no key to work with. Set storage.encryption.enabled: true and run `admin encryption init` first", what)
}

// authPassphrase resolves the master passphrase for an auth-encryption command
// and returns MasterPassphrase's error instead of discarding it: a refused or
// unreadable source used to surface only as "master passphrase must not be
// empty" (REVIEW-ENCRYPTIONOPS-1 F2).
func authPassphrase(cfg *config.Config, passSrc crypto.PassphraseSource) (string, error) {
	if !cfg.Storage.Encryption.Enabled {
		return "", nil
	}
	return MasterPassphrase(cfg, passSrc)
}

// requireAuthKeysBeforeDB refuses missing keys BEFORE an auth-encryption
// command opens the database: opening a SQLite path creates the file, so a run
// from the wrong directory (or with a wrong dek_path) refused for missing keys
// but left a fresh empty database behind (KEYMATERIAL-RESCUE-1, the #3523
// family; openKeyWriter has the same order). With allowPending, a leftover
// dek.key.pending skips the check: the crash recovery of rotate and migrate may
// still promote it into the DEK, and openAuthKeyWriter checks again after it.
func requireAuthKeysBeforeDB(cfg *config.Config, allowPending bool) error {
	if !cfg.Storage.Encryption.Enabled || (allowPending && pendingDEKExists(cfg, ".")) {
		return nil
	}
	if encryption.NewService(&cfg.Storage.Encryption, ".").WrappedDEKExists() {
		return nil
	}
	return missingKeysError(cfg, ".")
}

// requireAuthReaderKeys is requireAuthKeysBeforeDB for the read-only
// auth-encryption commands (status, validate): besides the DEK, every file
// RequiredKeyFilePaths names must exist, because Initialize generates a missing
// salt and a stray salt beside a live DEK makes the key set unusable (keys audit
// F2, the same check as the reader branch of initLocalKeyOpService). Writers
// (enable, rotate, migrate) keep the DEK-only check, as openKeyWriter does.
func requireAuthReaderKeys(cfg *config.Config) error {
	if err := requireAuthKeysBeforeDB(cfg, false); err != nil {
		return err
	}
	if !cfg.Storage.Encryption.Enabled {
		return nil
	}
	return requireRequiredKeyFiles(cfg, ".")
}

func openDatabase(cfg *config.Config) (*gorm.DB, error) {
	// Honor cfg.Storage.Type via the storage package instead of hardwiring SQLite
	// (ADR-049). OpenGormDB does not migrate — these auth-encryption operations
	// run against an already-initialized database.
	return storage.OpenGormDB(cfg)
}

func ShowAuthEncryptionStats(db *gorm.DB, encryptionEnabled bool) error {
	fmt.Println("\n📊 Authentication Data Statistics")
	fmt.Println("-" + string(make([]rune, 32)))

	var apiClientCount, encryptedAPIClientCount int64
	db.Model(&models.APIClient{}).Count(&apiClientCount)
	if encryptionEnabled {
		db.Model(&models.APIClient{}).Where("encrypted_client_secret IS NOT NULL").Count(&encryptedAPIClientCount)
	}
	fmt.Printf("🔑 API Clients: %d total", apiClientCount)
	if encryptionEnabled {
		fmt.Printf(" (%d encrypted)", encryptedAPIClientCount)
	}
	fmt.Println()

	// Sessions have no encrypted-count: the live write path only ever hashes
	// session tokens, never encrypts them, so there is nothing to report (#1641).
	var sessionCount int64
	db.Model(&models.Session{}).Count(&sessionCount)
	fmt.Printf("🎫 Sessions: %d total\n", sessionCount)

	var apiTokenCount, encryptedAPITokenCount int64
	db.Model(&models.APIToken{}).Count(&apiTokenCount)
	if encryptionEnabled {
		db.Model(&models.APIToken{}).Where("encrypted_token IS NOT NULL").Count(&encryptedAPITokenCount)
	}
	fmt.Printf("🎟️  API Tokens: %d total", apiTokenCount)
	if encryptionEnabled {
		fmt.Printf(" (%d encrypted)", encryptedAPITokenCount)
	}
	fmt.Println()

	var resetTokenCount, encryptedResetTokenCount int64
	db.Model(&models.PasswordReset{}).Count(&resetTokenCount)
	if encryptionEnabled {
		db.Model(&models.PasswordReset{}).Where("encrypted_token IS NOT NULL").Count(&encryptedResetTokenCount)
	}
	fmt.Printf("🔄 Reset Tokens: %d total", resetTokenCount)
	if encryptionEnabled {
		fmt.Printf(" (%d encrypted)", encryptedResetTokenCount)
	}
	fmt.Println()

	return nil
}

// AuthStatusWithConfig is the testable core of `encryption auth-encryption
// status`. Read-only.
func AuthStatusWithConfig(cfg *config.Config, passSrc crypto.PassphraseSource) error {
	if err := requireAuthReaderKeys(cfg); err != nil {
		return err
	}
	db, err := openDatabase(cfg)
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer closeGormDB(db)
	authEnc := encryption.NewAuthEncryption(&cfg.Storage.Encryption, ".", db)
	if cfg.Storage.Encryption.Enabled && !authEnc.WrappedDEKExists() {
		return missingKeysError(cfg, ".")
	}
	passphrase, err := authPassphrase(cfg, passSrc)
	if err != nil {
		return err
	}
	if err := authEnc.Initialize(passphrase); err != nil {
		return fmt.Errorf("failed to initialize auth encryption: %w", err)
	}
	// #292/G62: take the same cross-process shared DEK lock the sibling DEK
	// operations (status/validate/fix-perms/upgrade-aad) already require, so this
	// fails fast instead of racing a concurrent migrate-provider/rotate.
	if err := authEnc.AcquireSharedKeyLock(); err != nil {
		authEnc.Shutdown()
		return withLockContentionHint(err, "a live server or an in-progress rotation/migrate-provider is using this key directory; stop it or wait for it to finish, then retry")
	}
	defer authEnc.Shutdown()
	status := authEnc.GetAuthEncryptionStatus()

	fmt.Println("🔐 Authentication Encryption Status")
	fmt.Println("=" + string(make([]rune, 35)))
	if status["enabled"].(bool) {
		fmt.Println("✅ Status: ENABLED")
	} else {
		// Report, stays (#4270 sweep): the configuration says disabled; like `status` with Enabled: false, that is the answer, not a failure.
		fmt.Println("❌ Status: DISABLED")
	}
	if status["initialized"].(bool) {
		fmt.Println("✅ Initialized: YES")
		if keyVersion, ok := status["key_version"]; ok {
			fmt.Printf("🔑 Key Version: %s\n", keyVersion)
		}
	} else {
		// Report, stays (#4270 sweep): Initialize above succeeded, so this only shows for a disabled configuration.
		fmt.Println("❌ Initialized: NO")
	}
	if err := ShowAuthEncryptionStats(db, status["enabled"].(bool)); err != nil {
		// Advisory, stays (#4270 sweep): the optional row counts; the key state above was already read.
		fmt.Printf("⚠️  Warning: Could not retrieve statistics: %v\n", err)
	}
	return nil
}

// EnableAuthEncryptionWithConfig is the testable core of `encryption
// auth-encryption enable`.
//
// --force re-runs the full path when the keys already exist; it cannot enable
// encryption that the configuration disables (F1).
func EnableAuthEncryptionWithConfig(cfg *config.Config, force bool, passSrc crypto.PassphraseSource, opts ...Option) error {
	passphrase, err := ResolveAuthEnablePassphrase(cfg, passSrc)
	return withResolvedPassphrase(passphrase, err, func(p []byte) error {
		return EnableAuthEncryptionWithPassphrase(cfg, force, p, opts...)
	})
}

// authEnableRefusal refuses an auth-encryption enable that cannot run, before
// any passphrase is read.
func authEnableRefusal(cfg *config.Config) error {
	if err := requireAuthEncryptionEnabled(cfg, "enable"); err != nil {
		return err
	}
	// A key writer like init: without keys (or with only a dek.key.pending a
	// restore staged) Initialize below generates a salt and a DEK, which beside
	// an unresolved restore would complete a half-installed set with keys that
	// never wrapped its data. Refused before the passphrase and the database;
	// checked again under the exclusive key lock before the database opens and
	// right before Initialize.
	if err := restorejournal.RefuseIfPresent(cfg); err != nil {
		return fmt.Errorf("refusing to enable authentication encryption: %w", err)
	}
	return nil
}

// ResolveAuthEnablePassphrase runs auth-encryption enable's refusals, then
// reads the master passphrase. It takes no lock and opens no key file or
// database; the caller wipes it.
func ResolveAuthEnablePassphrase(cfg *config.Config, passSrc crypto.PassphraseSource) ([]byte, error) {
	return resolveMasterPassphrase(cfg, passSrc, authEnableRefusal(cfg))
}

// authEnableLockedHook runs once enable holds the exclusive key lock, before
// it opens the database. Tests replace it to change the key directory there.
var authEnableLockedHook = func() {}

// EnableAuthEncryptionWithPassphrase is auth-encryption enable with the
// passphrase ResolveAuthEnablePassphrase returned; it repeats the refusals.
func EnableAuthEncryptionWithPassphrase(cfg *config.Config, force bool, passphraseBytes []byte, opts ...Option) error {
	if err := authEnableRefusal(cfg); err != nil {
		return err
	}
	passphrase := string(passphraseBytes)
	// No database handle: enable reads and writes no row, and opening the
	// database creates a SQLite file. The open below runs only once the key
	// lock is held, so a refused enable leaves no empty live database behind
	// (beside a restore that holds the key lock, that file made the restore
	// fail closed with its journal kept; KEY-LOCK-TAILS-2).
	// This nil-db handle runs no RecoverInterruptedRotation: without a
	// database it refuses (encryption.ErrRecoveryNeedsDatabase) and keeps
	// dek.key.pending, which after a committed sweep is the only copy of the
	// DEK the rows are sealed under (INV-ENCRYPTION-pending-dek-kept-after-commit).
	// A recovery here needs UseDB first, as openAuthKeyWriter does.
	authEnc := encryption.NewAuthEncryption(&cfg.Storage.Encryption, ".", nil)
	// #2915: "already enabled" is read from disk BEFORE Initialize — a fresh
	// AuthEncryption is never initialized, so IsInitialized() here could never be
	// true. Initialize (which verifies the passphrase against the existing DEK) and
	// the lock still run; only the final message differs.
	// Without keys Initialize creates them, so this is a key writer like init:
	// the exclusive key lock comes first, before anything can be written
	// (KEY-LOCK-TAILS-1; it was a shared lock taken after Initialize, so a
	// live server or a concurrent key writer only refused it once the keys
	// were already created).
	if err := authEnc.AcquireExclusiveKeyLock(); err != nil {
		return fmt.Errorf("refusing to enable authentication encryption: %w", withLockContentionHint(err, "a live server or an in-progress key operation is using this key directory; stop it or wait for it to finish, then retry"))
	}
	defer authEnc.Shutdown()
	authEnableLockedHook()
	// Under the lock and before the database open: opening a SQLite path
	// creates the file, and a restore that started since the check above (it
	// takes the database lock, not this one) has moved the live database aside.
	if err := restorejournal.RefuseIfPresent(cfg); err != nil {
		return fmt.Errorf("refusing to enable authentication encryption: %w", err)
	}
	// The configured database must be reachable before keys are written.
	db, err := openDatabase(cfg)
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer closeGormDB(db)
	keysExist := authEnc.WrappedDEKExists()
	alreadyEnabled := keysExist && !force
	// Without keys, Initialize creates them: the audit write goes first. With
	// keys, Initialize only loads them and checks the passphrase, a refusal, so
	// the write follows it.
	o := collectOptions(opts)
	if !keysExist {
		if err := o.beforeFirstWrite(); err != nil {
			return err
		}
	}
	// The journal check that counts: under the lock and with nothing left
	// between it and Initialize (the ones above ran before the audit write). A
	// concurrent restore holds the database lock, which `admin` takes around
	// this command, not the key lock.
	if err := restorejournal.RefuseIfPresent(cfg); err != nil {
		return fmt.Errorf("refusing to enable authentication encryption: %w", err)
	}
	if err := authEnc.Initialize(passphrase); err != nil {
		return fmt.Errorf("failed to initialize auth encryption: %w", err)
	}
	if err := o.beforeFirstWrite(); err != nil {
		return err
	}
	if alreadyEnabled {
		fmt.Println("✅ Authentication encryption is already enabled")
		return nil
	}
	fmt.Println("✅ Authentication encryption enabled successfully")
	fmt.Println("🔑 New authentication tokens will be encrypted")
	fmt.Println("💡 Use 'auth-encryption migrate' to encrypt existing plaintext data")
	return nil
}

// RotateAuthEncryptionWithConfig is the testable core of `encryption
// auth-encryption rotate`. Delegates to AuthEncryption.RotateAuthEncryption, a
// true DEK rotation (RotateDEKWithSweep) covering every DEK-encrypted table,
// not just auth-specific ones.
//
// Fixes Finding S13 (docs/cli-split-inventory.md §8): the original CLI
// command took no lock at all at this call site and never called Shutdown()
// on its AuthEncryption, unlike its 4 siblings (status/enable/migrate/
// validate), which all explicitly acquire a lock and defer Shutdown. In
// practice RotateDEKWithSweep already takes the exclusive lock internally
// (idempotent — see Service.AcquireExclusiveKeyLock's doc comment), so the
// original gap was inconsistency and an unreleased-until-process-exit lock
// handle, not an actual unguarded rotation — but "happens to be safe because
// the process exits immediately after" is not a property this admin
// subcommand tree should depend on. This now acquires the exclusive lock
// explicitly, before calling RotateAuthEncryption, so a live server is
// refused with a clear message before any work starts (mirroring
// RotateWithConfig's own explicit call ahead of RotateDEKWithSweep's
// redundant internal one), and releases it deterministically via a deferred
// Shutdown.
//
// Crash safety: identical to RotateWithConfig (same underlying
// RotateDEKWithSweep sweep-transaction + redo-marker mechanism, ADR-010) — a
// kill at any point leaves exactly one of the old or new DEK consistently
// active and every row decryptable under it.
func RotateAuthEncryptionWithConfig(cfg *config.Config, confirm bool, passSrc crypto.PassphraseSource, opts ...Option) error {
	passphrase, err := ResolveAuthRotatePassphrase(cfg, confirm, passSrc)
	return withResolvedPassphrase(passphrase, err, func(p []byte) error {
		return RotateAuthEncryptionWithPassphrase(cfg, confirm, p, opts...)
	})
}

// authRotateRefusal refuses an auth-encryption rotate that cannot run, before
// any passphrase is read.
func authRotateRefusal(cfg *config.Config, confirm bool) error {
	if !confirm {
		return fmt.Errorf("key rotation requires --confirm flag. This operation will re-encrypt all authentication data")
	}
	return requireAuthEncryptionEnabled(cfg, "rotate")
}

// ResolveAuthRotatePassphrase runs auth-encryption rotate's refusals, then
// reads the master passphrase. It takes no lock and opens no key file or
// database; the caller wipes it.
func ResolveAuthRotatePassphrase(cfg *config.Config, confirm bool, passSrc crypto.PassphraseSource) ([]byte, error) {
	return resolveMasterPassphrase(cfg, passSrc, authRotateRefusal(cfg, confirm))
}

// RotateAuthEncryptionWithPassphrase is auth-encryption rotate with the
// passphrase ResolveAuthRotatePassphrase returned; it repeats the refusals.
func RotateAuthEncryptionWithPassphrase(cfg *config.Config, confirm bool, passphraseBytes []byte, opts ...Option) error {
	if err := authRotateRefusal(cfg, confirm); err != nil {
		return err
	}
	passphrase := string(passphraseBytes)
	if err := requireAuthKeysBeforeDB(cfg, true); err != nil {
		return err
	}
	authEnc, db, err := openAuthKeyWriter(cfg, passphrase, "rotate")
	if err != nil {
		return err
	}
	defer closeGormDB(db)
	defer authEnc.Shutdown()
	if err := collectOptions(opts).beforeFirstWrite(); err != nil {
		return err
	}

	fmt.Println("🔄 Starting authentication encryption key rotation...")
	if err := authEnc.RotateAuthEncryption(passphrase); err != nil {
		return fmt.Errorf("failed to rotate auth encryption keys: %w", err)
	}
	fmt.Println("✅ Authentication encryption key rotation completed successfully")
	fmt.Println("🔑 All authentication data has been re-encrypted with new keys")
	return nil
}

// MigrateAuthDataWithConfig is the testable core of `encryption
// auth-encryption migrate`.
func MigrateAuthDataWithConfig(cfg *config.Config, dryRun bool, passSrc crypto.PassphraseSource, opts ...Option) error {
	passphrase, err := ResolveAuthMigratePassphrase(cfg, passSrc)
	return withResolvedPassphrase(passphrase, err, func(p []byte) error {
		return MigrateAuthDataWithPassphrase(cfg, dryRun, p, opts...)
	})
}

// ResolveAuthMigratePassphrase runs auth-encryption migrate's refusal, then
// reads the master passphrase. It takes no lock and opens no key file or
// database; the caller wipes it.
func ResolveAuthMigratePassphrase(cfg *config.Config, passSrc crypto.PassphraseSource) ([]byte, error) {
	return resolveMasterPassphrase(cfg, passSrc, requireAuthEncryptionEnabled(cfg, "migrate"))
}

// MigrateAuthDataWithPassphrase is auth-encryption migrate with the passphrase
// ResolveAuthMigratePassphrase returned; it repeats the refusal.
func MigrateAuthDataWithPassphrase(cfg *config.Config, dryRun bool, passphraseBytes []byte, opts ...Option) error {
	if err := requireAuthEncryptionEnabled(cfg, "migrate"); err != nil {
		return err
	}
	passphrase := string(passphraseBytes)
	if err := requireAuthKeysBeforeDB(cfg, true); err != nil {
		return err
	}
	// migrate writes under the current DEK without rotating it, exactly like
	// upgrade-aad: exclusive, after crash recovery, so it never writes under a
	// DEK an interrupted rotation has already retired (#292/G62 took only the
	// shared lock).
	authEnc, db, err := openAuthKeyWriter(cfg, passphrase, "migrate authentication data")
	if err != nil {
		return err
	}
	defer closeGormDB(db)
	defer authEnc.Shutdown()
	if !dryRun {
		if err := collectOptions(opts).beforeFirstWrite(); err != nil {
			return err
		}
	}

	if dryRun {
		fmt.Println("🔍 DRY RUN: Analyzing authentication data for migration...")
	} else {
		fmt.Println("🔄 Migrating authentication data to encrypted storage...")
	}

	// Sessions, API clients, and API tokens are deliberately NOT run through
	// this migration — their columns hold a SHA-256 hash, never plaintext (see
	// models.Session/APIClient/APIToken), so there is no plaintext state for
	// this migration to move out of them. A prior version of this file DID
	// migrate them, treating the hash as if it were a real secret and then
	// NULLing the column in the same update — for sessions that mass-
	// invalidated every logged-in user session while reporting success. See
	// git history for the removed migrateSessions/migrateAPIClients/
	// migrateAPITokens if this ever needs revisiting.
	if err := MigratePasswordResetTokens(db, authEnc, dryRun); err != nil {
		return fmt.Errorf("failed to migrate password reset tokens: %w", err)
	}

	if dryRun {
		fmt.Println("✅ Dry run completed. Use without --dry-run to perform actual migration")
	} else {
		fmt.Println("✅ Authentication data migration completed successfully")
	}
	return nil
}

func MigratePasswordResetTokens(db *gorm.DB, authEnc *encryption.AuthEncryption, dryRun bool) error {
	var resets []models.PasswordReset
	if err := db.Where("token != '' AND encrypted_token IS NULL").Find(&resets).Error; err != nil {
		return err
	}
	fmt.Printf("🔄 Found %d password reset tokens to migrate\n", len(resets))
	if dryRun {
		return nil
	}
	for _, reset := range resets {
		enc, meta, err := authEnc.EncryptPasswordResetToken(reset.Token, reset.UserID)
		if err != nil {
			return fmt.Errorf("failed to encrypt password reset token %d: %w", reset.ID, err)
		}
		// The plaintext column is cleared (set to NULL, not "") in the same update
		// as the encrypted write, and NULL — not "" — avoids colliding with the
		// unique index on this column when a second row is migrated (NULL is
		// exempt from uniqueness checks on every backend this targets).
		if err := db.Model(&reset).Updates(map[string]any{
			"encrypted_token": enc,
			"token_metadata":  meta,
			"token":           nil,
		}).Error; err != nil {
			return fmt.Errorf("failed to update password reset token %d: %w", reset.ID, err)
		}
	}
	return nil
}

// ValidateAuthEncryptionWithConfig is the testable core of `encryption
// auth-encryption validate`. Read-only.
func ValidateAuthEncryptionWithConfig(cfg *config.Config, verbose bool, passSrc crypto.PassphraseSource) error {
	if err := requireAuthEncryptionEnabled(cfg, "validate"); err != nil {
		return err
	}
	passphrase, err := authPassphrase(cfg, passSrc)
	if err != nil {
		return err
	}
	if err := requireAuthReaderKeys(cfg); err != nil {
		return err
	}
	db, err := openDatabase(cfg)
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer closeGormDB(db)
	authEnc := encryption.NewAuthEncryption(&cfg.Storage.Encryption, ".", db)
	if !authEnc.WrappedDEKExists() {
		return missingKeysError(cfg, ".")
	}
	if err := authEnc.Initialize(passphrase); err != nil {
		return fmt.Errorf("failed to initialize auth encryption: %w", err)
	}
	// #292/G62: take the same cross-process shared DEK lock the sibling DEK
	// operations (status/validate/fix-perms/upgrade-aad) already require, so this
	// fails fast instead of racing a concurrent migrate-provider/rotate.
	if err := authEnc.AcquireSharedKeyLock(); err != nil {
		authEnc.Shutdown()
		return withLockContentionHint(err, "a live server or an in-progress rotation/migrate-provider is using this key directory; stop it or wait for it to finish, then retry")
	}
	defer authEnc.Shutdown()

	fmt.Println("🔍 Validating authentication encryption...")

	var unmigrated int

	// Sessions, API clients, and API tokens are deliberately not validated
	// here, for the identical reason MigrateAuthDataWithConfig skips them —
	// their columns always hold a hash, never plaintext, so there is no
	// "unmigrated plaintext" state to detect. A prior version queried them
	// anyway and reported a permanent false positive on every row.
	n, err := ValidatePasswordResetTokens(db, authEnc, verbose)
	if err != nil {
		return fmt.Errorf("password reset token validation failed: %w", err)
	}
	unmigrated += n

	// A non-zero unmigrated count is reported per-row above and turns this
	// into a non-zero exit rather than a silent pass (#292).
	if unmigrated > 0 {
		// Returns an error right below: already correct (#4270 sweep).
		fmt.Printf("❌ %d authentication row(s) still hold a plaintext value with no encrypted counterpart — run `auth-encryption migrate`\n", unmigrated)
		return fmt.Errorf("%d authentication row(s) need migration to encrypted storage", unmigrated)
	}

	fmt.Println("✅ All authentication encryption validation checks passed")
	return nil
}

func ValidatePasswordResetTokens(db *gorm.DB, authEnc *encryption.AuthEncryption, verbose bool) (int, error) {
	var resets []models.PasswordReset
	if err := db.Where("encrypted_token IS NOT NULL").Find(&resets).Error; err != nil {
		return 0, err
	}
	if verbose {
		fmt.Printf("🔄 Validating %d encrypted password reset tokens...\n", len(resets))
	}
	for _, reset := range resets {
		if _, err := authEnc.DecryptPasswordResetToken(reset.EncryptedToken, []byte(reset.TokenMetadata), reset.UserID); err != nil {
			return 0, fmt.Errorf("failed to decrypt password reset token %d: %w", reset.ID, err)
		}
		if verbose {
			fmt.Printf("  ✅ Reset Token %d: OK\n", reset.ID)
		}
	}

	var unmigrated []models.PasswordReset
	if err := db.Where("token != '' AND token IS NOT NULL AND encrypted_token IS NULL").Find(&unmigrated).Error; err != nil {
		return 0, err
	}
	for _, reset := range unmigrated {
		fmt.Printf("  ⚠️  Reset Token %d: plaintext token with no encrypted counterpart — needs migration\n", reset.ID)
	}
	return len(unmigrated), nil
}

// openAuthKeyWriter is openKeyWriter for the auth-encryption commands that
// rotate the DEK or write under it (rotate, migrate): the exclusive key lock,
// the interrupted-restore refusal, the key-set manifest step, DEK-rotation crash
// recovery, existing keys only, Initialize, then the KEK epoch check. The
// database is opened after the lock and the refusals, as in openKeyWriter.
// The caller must Shutdown the returned handler and close the database.
func openAuthKeyWriter(cfg *config.Config, passphrase, what string) (*encryption.AuthEncryption, *gorm.DB, error) {
	// No database handle yet: opening a SQLite path creates the file, so a
	// rotate or migrate refused by the lock or the journal (a restore that has
	// moved the live database aside) must not have opened it (#5306).
	authEnc := encryption.NewAuthEncryption(&cfg.Storage.Encryption, ".", nil)
	// The lock, the interrupted-restore refusal (#5306) and the key-set
	// manifest step (#2900), shared with openKeyWriter.
	if err := lockKeyDirForWrite(cfg, authEnc, what); err != nil {
		return nil, nil, err
	}
	db, err := openDatabase(cfg)
	if err != nil {
		authEnc.Shutdown()
		return nil, nil, fmt.Errorf("failed to open database: %w", err)
	}
	authEnc.UseDB(db)
	fail := func(err error) (*encryption.AuthEncryption, *gorm.DB, error) {
		closeGormDB(db)
		authEnc.Shutdown()
		return nil, nil, err
	}
	if err := authEnc.RecoverInterruptedRotation(); err != nil {
		return fail(fmt.Errorf("DEK-rotation crash recovery failed: %w", err))
	}
	if cfg.Storage.Encryption.Enabled && !authEnc.WrappedDEKExists() {
		return fail(missingKeysError(cfg, "."))
	}
	if err := authEnc.Initialize(passphrase); err != nil {
		return fail(fmt.Errorf("failed to initialize auth encryption: %w", err))
	}
	// The KEK epoch (#4992), as in openKeyWriter: refuse a host whose key files
	// are from before a rotate-kek / migrate-provider run elsewhere, before
	// anything is written.
	if cfg.Storage.Encryption.Enabled {
		if err := checkKEKEpoch(db, authEnc); err != nil {
			return fail(fmt.Errorf("refusing to %s: %w", what, err))
		}
	}
	return authEnc, db, nil
}
