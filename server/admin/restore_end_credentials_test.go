// restore_end_credentials_test.go pins REDTEAM D-2, DATA F4 and ASBUILT-1
// decision 3(b): `admin restore` ends every credential its archive carried
// (sessions, personal access tokens, machine credentials, service-account
// tokens, unused MFA recovery codes, password-reset rows, active setup links,
// in-flight step-up tokens) and leaves dynamic-secret leases alone, saying so
// in admin.restore_completed; --keep-credentials keeps them all as the
// archive had them and records admin.restore_credentials_kept after it. The archive is
// a real `admin backup` of a deployment holding one of each; SQLite and, with
// KEYORIX_TEST_PG_DSN, PostgreSQL. Not t.Parallel(): package-level cobra flag
// vars and chdir.
package admin

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// credentialFixture names what seedRestoreCredentials wrote.
type credentialFixture struct {
	usedCodeAt time.Time
}

// seedRestoreCredentials writes one credential of every kind the restore
// ends, a used recovery code and a consumed setup link (already ended), and
// an active dynamic-secret lease (never ended).
func seedRestoreCredentials(t *testing.T, db *gorm.DB) credentialFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	later := now.Add(24 * time.Hour)
	usedAt := now.Add(-time.Hour)
	user := models.User{Username: "asbuilt-user", UsernameFolded: "asbuilt-user", Email: "asbuilt@example.invalid"}
	require.NoError(t, db.Create(&user).Error)
	mi := models.MachineIdentity{Name: "asbuilt-ci", IdentityType: "ci", State: "active"}
	require.NoError(t, db.Create(&mi).Error)
	for _, row := range []any{
		&models.Session{UserID: user.ID, SessionToken: "asbuilt-session-hash", CreatedAt: now, ExpiresAt: &later},
		&models.PersonalAccessToken{UserID: user.ID, Name: "asbuilt-pat", TokenHash: "asbuilt-pat-hash", CreatedAt: now},
		&models.MachineIdentityCredential{MachineIdentityID: mi.ID, Name: "asbuilt-mc", TokenHash: "asbuilt-mc-hash", CreatedAt: now},
		&models.APIToken{UserID: &user.ID, Token: "asbuilt-api-hash", CreatedAt: now},
		&models.MFARecoveryCode{UserID: user.ID, CodeHash: "asbuilt-code-unused"},
		&models.MFARecoveryCode{UserID: user.ID, CodeHash: "asbuilt-code-used", UsedAt: &usedAt},
		&models.PasswordReset{UserID: user.ID, Token: "asbuilt-reset", ExpiresAt: &later, CreatedAt: now},
		&models.SetupToken{TokenHash: "asbuilt-setup-active", Purpose: "account_setup", SubjectUserID: &user.ID, State: "active", ExpiresAt: later, CreatedAt: now},
		&models.SetupToken{TokenHash: "asbuilt-setup-consumed", Purpose: "account_setup", SubjectUserID: &user.ID, State: "consumed", ExpiresAt: later, CreatedAt: now, ConsumedAt: &usedAt},
		&models.MFAStepupToken{UserID: user.ID, ExpiresAt: later, CreatedAt: now},
		&models.DynamicSecretLease{LeaseID: "asbuilt-lease", RoleName: "asbuilt_role", Status: "active", IssuedAt: now, ExpiresAt: later},
	} {
		require.NoError(t, db.Create(row).Error, "seed %T", row)
	}
	return credentialFixture{usedCodeAt: usedAt}
}

// requireCredentialsEnded asserts the restored db holds the fixture with
// every credential ended and the lease untouched.
func requireCredentialsEnded(t *testing.T, db *gorm.DB, fx credentialFixture) {
	t.Helper()
	count := func(model any, where string, args ...any) int64 {
		var n int64
		require.NoError(t, db.Model(model).Where(where, args...).Count(&n).Error)
		return n
	}
	require.Zero(t, count(&models.Session{}, "1 = 1"), "sessions must be deleted (asbuilt-session-hash)")
	require.Equal(t, int64(1), count(&models.PersonalAccessToken{}, "revoked = ?", true), "the PAT must be revoked")
	require.Equal(t, int64(1), count(&models.MachineIdentityCredential{}, "revoked = ?", true), "the machine credential must be revoked")
	require.Equal(t, int64(1), count(&models.APIToken{}, "revoked = ?", true), "the service-account token must be revoked")
	require.Zero(t, count(&models.MFARecoveryCode{}, "used_at IS NULL"), "every recovery code must be used")
	var used models.MFARecoveryCode
	require.NoError(t, db.Where("code_hash = ?", "asbuilt-code-used").First(&used).Error)
	require.NotNil(t, used.UsedAt)
	require.True(t, used.UsedAt.Equal(fx.usedCodeAt), "a code used before the backup keeps its used_at: %v", used.UsedAt)
	require.Zero(t, count(&models.PasswordReset{}, "1 = 1"), "password-reset rows must be deleted")
	require.Equal(t, int64(1), count(&models.SetupToken{}, "token_hash = ? AND state = ?", "asbuilt-setup-active", "expired"), "the active setup link must be expired")
	require.Equal(t, int64(1), count(&models.SetupToken{}, "token_hash = ? AND state = ?", "asbuilt-setup-consumed", "consumed"), "a consumed setup link stays consumed")
	require.Zero(t, count(&models.MFAStepupToken{}, "1 = 1"), "step-up tokens must be deleted")
	require.Equal(t, int64(1), count(&models.DynamicSecretLease{}, "lease_id = ? AND status = ?", "asbuilt-lease", "active"), "a dynamic-secret lease is not touched")
	require.Equal(t, int64(1), count(&models.User{}, "username = ?", "asbuilt-user"), "the user is restored")
}

// requireCredentialsKept asserts the restored db holds the fixture as seeded.
func requireCredentialsKept(t *testing.T, db *gorm.DB) {
	t.Helper()
	count := func(model any, where string, args ...any) int64 {
		var n int64
		require.NoError(t, db.Model(model).Where(where, args...).Count(&n).Error)
		return n
	}
	require.Equal(t, int64(1), count(&models.Session{}, "session_token = ?", "asbuilt-session-hash"))
	require.Equal(t, int64(1), count(&models.PersonalAccessToken{}, "revoked = ?", false))
	require.Equal(t, int64(1), count(&models.MachineIdentityCredential{}, "revoked = ?", false))
	require.Equal(t, int64(1), count(&models.APIToken{}, "revoked = ?", false))
	require.Equal(t, int64(1), count(&models.MFARecoveryCode{}, "used_at IS NULL"))
	require.Equal(t, int64(1), count(&models.PasswordReset{}, "1 = 1"))
	require.Equal(t, int64(1), count(&models.SetupToken{}, "state = ?", "active"))
	require.Equal(t, int64(1), count(&models.MFAStepupToken{}, "1 = 1"))
	require.Equal(t, int64(1), count(&models.DynamicSecretLease{}, "status = ?", "active"))
}

// requireCredentialEvent asserts the restore recorded want (and not the
// other credential event) after its admin.restore_completed row.
// requireCredentialEvent checks the audit record of the credential step: the
// default tells it in admin.restore_completed (no extra event), and
// --keep-credentials records admin.restore_credentials_kept after it.
func requireCredentialEvent(t *testing.T, db *gorm.DB, kept bool) {
	t.Helper()
	var completed, ev []models.AuditEvent
	require.NoError(t, db.Where("event_type = ?", "admin.restore_completed").Find(&completed).Error)
	require.Len(t, completed, 1)
	require.NoError(t, db.Where("event_type = ?", restoreCredentialsKeptEvent).Find(&ev).Error)
	if !kept {
		require.Contains(t, completed[0].Description, credentialsEndedEventText)
		require.Empty(t, ev, "a default restore records no %s", restoreCredentialsKeptEvent)
		return
	}
	require.NotContains(t, completed[0].Description, credentialsEndedEventText)
	require.Len(t, ev, 1, "--keep-credentials must record %s", restoreCredentialsKeptEvent)
	require.Equal(t, credentialsKeptEventText, ev[0].Description)
	require.Greater(t, ev[0].ID, completed[0].ID, "%s is recorded after admin.restore_completed", restoreCredentialsKeptEvent)
}

// credentialArchive backs up a deployment seeded by seedRestoreCredentials
// (PostgreSQL at srcDSN, SQLite when srcDSN is "") and returns the archive.
func credentialArchive(t *testing.T, srcDSN string) ([]byte, credentialFixture) {
	t.Helper()
	srcDir := t.TempDir()
	chdirTest(t, srcDir)
	initTargetKeys(t, srcDir)
	if srcDSN == "" {
		configPathFlag = writeBackupRestoreTestConfig(t, srcDir, filepath.Join(srcDir, "secrets.db"))
	} else {
		configPathFlag = writePostgresBackupRestoreTestConfig(t, srcDir, srcDSN)
	}
	srcCfg, err := loadConfig()
	require.NoError(t, err)
	st, err := storage.NewStorageFactory().CreateStorage(srcCfg)
	require.NoError(t, err)
	t.Cleanup(func() { closeTestStorage(st) })
	var fx credentialFixture
	withConfigDB(t, srcCfg, func(db *gorm.DB) { fx = seedRestoreCredentials(t, db) })
	serveFirstAuditTick(t, srcCfg)
	path := filepath.Join(t.TempDir(), "src-backup.tar.gz")
	backupOutput = path
	backupExclusive = false
	out, err := captureStdout(t, func() error { return runAdminBackup(nil, nil) })
	require.NoError(t, err, "output was:\n%s", out)
	b, err := os.ReadFile(path) // #nosec G304 -- this test's own backup output
	require.NoError(t, err)
	return b, fx
}

// restoreCredentialArchive restores archive onto a fresh target (SQLite, or
// PostgreSQL on a fresh database of base) and returns stdout and the target
// config.
func restoreCredentialArchive(t *testing.T, archive []byte, base string, keep bool) (string, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	chdirTest(t, dir)
	if base == "" {
		configPathFlag = writeBackupRestoreTestConfig(t, dir, filepath.Join(dir, "secrets.db"))
	} else {
		configPathFlag = writePostgresBackupRestoreTestConfig(t, dir, pgAdminIsolatedDatabaseDSN(t, base))
	}
	cfg, err := loadConfig()
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "input.tar.gz")
	require.NoError(t, os.WriteFile(path, archive, 0o600))
	restoreInput = path
	restoreOverwriteExisting, restoreReplaceExistingData, restoreAllowRollback = false, false, false
	restoreMaxEntryBytes, restoreMaxTotalBytes = 0, 0
	orig := restoreKeepCredentials
	restoreKeepCredentials = keep
	t.Cleanup(func() { restoreKeepCredentials = orig })
	out, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
	require.NoError(t, err, "output was:\n%s", out)
	return out, cfg
}

func testRestoreEndsCredentials(t *testing.T, srcDSN func() string, base string) {
	t.Run("default ends them", func(t *testing.T) {
		refusalTestSetup(t)
		archive, fx := credentialArchive(t, srcDSN())
		out, cfg := restoreCredentialArchive(t, archive, base, false)
		require.Contains(t, out, "Ended the credentials the archive carried: 1 session(s), 1 personal access token(s), "+
			"1 machine credential(s), 1 service-account token(s), 1 MFA recovery code(s), 1 password-reset row(s), 1 setup link(s), "+
			"1 in-flight MFA/SSO step(s)")
		withConfigDB(t, cfg, func(db *gorm.DB) {
			requireCredentialsEnded(t, db, fx)
			requireCredentialEvent(t, db, false)
		})
	})
	t.Run("--keep-credentials keeps them", func(t *testing.T) {
		refusalTestSetup(t)
		archive, _ := credentialArchive(t, srcDSN())
		out, cfg := restoreCredentialArchive(t, archive, base, true)
		require.Contains(t, out, "--keep-credentials is in effect")
		require.NotContains(t, out, "Ended the credentials")
		withConfigDB(t, cfg, func(db *gorm.DB) {
			requireCredentialsKept(t, db)
			requireCredentialEvent(t, db, true)
		})
	})
}

func TestAdminRestore_EndsRestoredCredentials_SQLite(t *testing.T) {
	testRestoreEndsCredentials(t, func() string { return "" }, "")
}

func TestAdminRestore_EndsRestoredCredentials_Postgres(t *testing.T) {
	base := pgAdminTestDSN(t)
	testRestoreEndsCredentials(t, func() string { return pgAdminIsolatedDatabaseDSN(t, base) }, base)
}
