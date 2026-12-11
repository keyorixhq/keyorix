package admin

// FIX-AUDIT-OUTAGE-ADMIN-CLI-1 item 2 (G7, ADR-112 Amendment 9 rules 1 and 8):
// the admin commands that store a new credential or hand out key material,
// `recovery-key rotate`, `backup` and `audit export-checkpoint-key`, write
// their audit row strictly. Before the fix each one completed (a stored
// recovery key, an archive of the database and its keys, the checkpoint key in
// a file) and then wrote its row best effort (recordAdminAction): an audit
// outage left the credential or the copy in place with a printed note and no
// row. The outage is a trigger in the database (setAuditOutage), on SQLite and,
// with KEYORIX_TEST_PG_DSN, on PostgreSQL.

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
)

// keyMaterialBackends runs body against a configured, migrated database with
// encryption on and a generation-1 recovery key: SQLite, and PostgreSQL when
// KEYORIX_TEST_PG_DSN is set. configPathFlag points at its config.
func keyMaterialBackends(t *testing.T, body func(t *testing.T, cfg *config.Config, oldKey string)) {
	t.Run("sqlite", func(t *testing.T) {
		resetBackupRestoreFlags(t)
		env := newCeremonyEnv(t)
		serveFirstAuditTick(t, env.cfg)
		body(t, env.cfg, env.oldKey)
	})
	t.Run("postgres", func(t *testing.T) {
		resetBackupRestoreFlags(t)
		pgAdminTestDSN(t)
		newCeremonyEnv(t) // for its flag resets; its SQLite database is not used below
		t.Setenv("KEYORIX_MASTER_PASSWORD", liveTestPassphrase)
		cfg, _, _, _ := pgLiveSource(t)
		var oldKey string
		require.NoError(t, withUsableStorage(cfg, func(store corestorage.Storage) error {
			oldKey = seedRecoveryKey(t, context.Background(), store)
			return nil
		}))
		body(t, cfg, oldKey)
	})
}

func requireRecoveryKeyUnchanged(t *testing.T, cfg *config.Config, oldKey string) {
	t.Helper()
	require.NoError(t, withUsableStorage(cfg, func(store corestorage.Storage) error {
		rec, found, err := store.GetRecoveryKeyRecord(context.Background())
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, 1, rec.KeyVersion, "the key generation moved without an audit row")
		require.True(t, recoverykey.Verify(oldKey, rec.KeyHash), "the old recovery key no longer verifies")
		return nil
	}))
}

func auditOutageCount(t *testing.T, cfg *config.Config, eventType string) int64 {
	t.Helper()
	var n int64
	withConfigDB(t, cfg, func(db *gorm.DB) { n = countEventsOfType(t, db, eventType) })
	return n
}

func TestRotateRecoveryKey_AuditOutage_StoresNothing(t *testing.T) {
	const event = "admin.recovery_key.rotated"
	t.Run("unattended", func(t *testing.T) {
		keyMaterialBackends(t, func(t *testing.T, cfg *config.Config, oldKey string) {
			withConfigDB(t, cfg, func(db *gorm.DB) { setAuditOutage(t, db, event) })
			sheet := sheetPath(t)
			_, r := rotateUnattended(t, false, nil, func() { rotateRecoveryKeyFile = sheet })
			require.Error(t, r.err, "rotate must fail when its audit row cannot be written; stdout:\n%s", r.stdout)
			require.NotContains(t, r.stdout, "note: could not record this action", "the outage must not be a printed note")
			requireRecoveryKeyUnchanged(t, cfg, oldKey)
			requireGone(t, sheet)
			require.Zero(t, auditOutageCount(t, cfg, event))
		})
	})
	t.Run("ceremony", func(t *testing.T) {
		keyMaterialBackends(t, func(t *testing.T, cfg *config.Config, oldKey string) {
			withConfigDB(t, cfg, func(db *gorm.DB) { setAuditOutage(t, db, event) })
			_, group7 := pinCeremonyKey(t)
			sheet := sheetPath(t)
			out, err := rotateOnFakeTerminal(t, "s\n"+sheet+"\nc\n"+group7+"\n")
			require.Error(t, err, "rotate must fail when its audit row cannot be written; output:\n%s", out)
			require.Contains(t, out, "NOT stored")
			requireRecoveryKeyUnchanged(t, cfg, oldKey)
			requireGone(t, sheet)
			require.Zero(t, auditOutageCount(t, cfg, event))
		})
	})
}

func TestAdminBackup_AuditOutage_NoArchive(t *testing.T) {
	const event = "admin.backup_created"
	keyMaterialBackends(t, func(t *testing.T, cfg *config.Config, _ string) {
		if isPostgresStorage(cfg) {
			prevExclusive := backupExclusive
			t.Cleanup(func() { backupExclusive = prevExclusive })
			useFakeLiveBackupPresence(t)
			backupExclusive = false
		}
		withConfigDB(t, cfg, func(db *gorm.DB) { setAuditOutage(t, db, event) })
		archive := filepath.Join(t.TempDir(), "backup.tar.gz")
		backupOutput = archive
		out, err := captureStdout(t, func() error { return runAdminBackup(nil, nil) })
		require.Error(t, err, "backup must fail when its audit row cannot be written; output:\n%s", out)
		require.NotContains(t, out, "note: could not record this action", "the outage must not be a printed note")
		require.NotContains(t, out, "Backup written to")
		requireGone(t, archive)
		require.Zero(t, auditOutageCount(t, cfg, event))

		withConfigDB(t, cfg, func(db *gorm.DB) { clearAuditOutage(t, db) })
		backupOutput = filepath.Join(t.TempDir(), "backup.tar.gz")
		out, err = captureStdout(t, func() error { return runAdminBackup(nil, nil) })
		require.NoError(t, err, "output:\n%s", out)
		require.Equal(t, int64(1), auditOutageCount(t, cfg, event))
	})
}

func TestExportCheckpointKey_AuditOutage_WritesNoFile(t *testing.T) {
	const event = "admin.audit_checkpoint_key_exported"
	keyMaterialBackends(t, func(t *testing.T, cfg *config.Config, _ string) {
		prev := exportCheckpointKeyOutput
		t.Cleanup(func() { exportCheckpointKeyOutput = prev })
		require.NoError(t, i18n.InitializeForTesting())
		withConfigDB(t, cfg, func(db *gorm.DB) { setAuditOutage(t, db, event) })
		keyFile := filepath.Join(t.TempDir(), "checkpoint.key")
		exportCheckpointKeyOutput = keyFile
		out, err := captureStdout(t, func() error { return runExportCheckpointKey(nil, nil) })
		require.Error(t, err, "the export must fail when its audit row cannot be written; output:\n%s", out)
		require.NotContains(t, out, "note: could not record this action", "the outage must not be a printed note")
		_, statErr := os.Stat(keyFile)
		require.True(t, os.IsNotExist(statErr), "the checkpoint key was written without an audit row")
		require.Zero(t, auditOutageCount(t, cfg, event))

		withConfigDB(t, cfg, func(db *gorm.DB) { clearAuditOutage(t, db) })
		out, err = captureStdout(t, func() error { return runExportCheckpointKey(nil, nil) })
		require.NoError(t, err, "output:\n%s", out)
		require.FileExists(t, keyFile)
		require.Equal(t, int64(1), auditOutageCount(t, cfg, event))
	})
}
