// restore_audit_anchor_floor_test.go covers #5292: a restore without
// --allow-rollback did not floor the audit_events id at the restored
// retention anchor's RowID-1. An archive whose audit table a purge emptied
// (the purge committed, the process died before its own system.audit_purge
// event was written) holds a signed restart anchor at #N and no row, so the
// restored sequence started again at #1 and the restore's own events, and
// every later write, sat below the anchor: BROKEN although nothing was
// tampered with.
//
// Each test drives the real `admin backup` and `admin restore`, then writes
// one more audit event, runs the restored server's first checkpoint tick and
// re-runs the restore's verifier. SQLite always;
// Postgres when KEYORIX_TEST_PG_DSN is set. Not t.Parallel(): package-level
// cobra flag vars and chdir.
package admin

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// seedFullyPurgedAuditChain logs three events older than the retention window,
// runs the real retention purge (every row goes, a signed restart anchor is
// written) and removes the purge's own event, as a crash between the purge's
// commit and that write leaves it. It returns the anchor's RowID.
func seedFullyPurgedAuditChain(t *testing.T, cfg *config.Config, st corestorage.Storage, svc *encryption.Service) uint {
	t.Helper()
	ctx := context.Background()
	key, keyID, ok := svc.AuditCheckpointKey()
	require.True(t, ok, "the KEK-derived audit checkpoint key must be available")
	c := core.NewKeyorixCore(st)
	c.SetAuditCheckpointKey(key, keyID)
	ok2 := true
	for i := range 3 {
		require.NoError(t, st.LogAuditEvent(ctx, &models.AuditEvent{
			EventType: "secret.read", Description: "audit anchor floor test", Success: &ok2,
			EventTime: time.Now().UTC().AddDate(0, 0, -(40 + i)),
		}))
	}
	res, err := c.PurgeAuditLogs(ctx, core.AuditLogRetentionConfig{RetentionDays: 30})
	require.NoError(t, err)
	require.EqualValues(t, 3, res.DeletedCount)

	gdb, err := storage.OpenGormDB(cfg)
	require.NoError(t, err)
	defer closeGormDB(gdb)
	require.NoError(t, gdb.Exec("DELETE FROM audit_events WHERE event_type = ?", "system.audit_purge").Error)
	var left int64
	require.NoError(t, gdb.Model(&models.AuditEvent{}).Count(&left).Error)
	require.Zero(t, left, "test bug: the source audit table must be empty")
	var anchorVal string
	require.NoError(t, gdb.Raw("SELECT value FROM system_metadata WHERE key = ?", "audit_retention_anchor").Row().Scan(&anchorVal))
	a, ok := auditverify.ParseRetentionAnchorValue(anchorVal)
	require.True(t, ok, "the purge must leave a retention anchor (%q)", anchorVal)
	require.True(t, a.SigMatches(key), "the retention anchor must be signed with the checkpoint key")
	require.Empty(t, a.EntryHash, "a purge that empties the table writes a restart anchor")
	require.Greater(t, a.RowID, uint64(1))
	return uint(a.RowID)
}

// restoreThenWriteThenVerify restores archivePath into the config at
// configPath, writes one audit event, runs the first checkpoint tick and
// re-runs the restore's verifier.
func restoreThenWriteThenVerify(t *testing.T, archivePath string, verify func(*config.Config) error) string {
	t.Helper()
	restoreInput = archivePath
	restoreOverwriteExisting = false
	restoreMaxEntryBytes = 0
	restoreMaxTotalBytes = 0
	out, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
	require.NoError(t, err, "restore output was:\n%s", out)
	// The restore verifies the archive before install: an empty table under
	// its restart anchor. The floor itself is checked below, once events are
	// written after the restore (before the fix the first sat at #1, below the
	// anchor, and walked BROKEN).
	require.Contains(t, out, "verify-audit on the restored database: VALID -- checked before install", "restore output was:\n%s", out)

	cfg, err := loadConfig()
	require.NoError(t, err)
	require.NoError(t, auditAdminAction(cfg, "admin.test_after_restore", "one audit write after the restore (test)"))
	// The restored server's first checkpoint tick signs the chain.
	serveFirstAuditTick(t, cfg)
	out, err = captureStdout(t, func() error { return verify(cfg) })
	require.NoError(t, err, "verify output was:\n%s", out)
	require.Contains(t, out, "verify-audit on the restored database: VALID", "verify output was:\n%s", out)
	return out
}

func requireAuditIDsFrom(t *testing.T, cfg *config.Config, rowID uint) {
	t.Helper()
	gdb, err := storage.OpenGormDB(cfg)
	require.NoError(t, err)
	defer closeGormDB(gdb)
	var minID uint
	require.NoError(t, gdb.Raw("SELECT MIN(id) FROM audit_events").Row().Scan(&minID))
	require.GreaterOrEqual(t, minID, rowID, "every audit event written after the restore must sit at or above the restart anchor's RowID")
}

func TestAdminRestore_EmptiedAuditTableWithAnchor_FloorsSequence_SQLite(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")

	srcDir := t.TempDir()
	chdirTest(t, srcDir)
	svc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, srcDir)
	require.NoError(t, svc.Initialize("test-passphrase-1234"))
	configPathFlag = writeBackupRestoreTestConfig(t, srcDir, filepath.Join(srcDir, "secrets.db"))
	srcCfg, err := loadConfig()
	require.NoError(t, err)
	st, err := createStorageClosedAtCleanup(t, srcCfg)
	require.NoError(t, err)
	rowID := seedFullyPurgedAuditChain(t, srcCfg, st, svc)

	archivePath := filepath.Join(t.TempDir(), "backup.tar.gz")
	backupOutput = archivePath
	out, err := captureStdout(t, func() error { return runAdminBackup(nil, nil) })
	require.NoError(t, err, "output was:\n%s", out)

	dstDir := t.TempDir()
	chdirTest(t, dstDir)
	dbPath := filepath.Join(dstDir, "secrets.db")
	configPathFlag = writeBackupRestoreTestConfig(t, dstDir, dbPath)
	restoreThenWriteThenVerify(t, archivePath, func(cfg *config.Config) error { return verifyRestoredAudit(cfg, dbPath) })
	dstCfg, err := loadConfig()
	require.NoError(t, err)
	requireAuditIDsFrom(t, dstCfg, rowID)
}

func TestAdminRestore_EmptiedAuditTableWithAnchor_FloorsSequence_Postgres(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")

	base := pgAdminTestDSN(t)
	srcDSN := pgAdminIsolatedDatabaseDSN(t, base)
	dstDSN := pgAdminIsolatedDatabaseDSN(t, base)

	srcDir := t.TempDir()
	chdirTest(t, srcDir)
	svc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, srcDir)
	require.NoError(t, svc.Initialize("test-passphrase-1234"))
	configPathFlag = writePostgresBackupRestoreTestConfig(t, srcDir, srcDSN)
	srcCfg, err := loadConfig()
	require.NoError(t, err)
	st, err := createStorageClosedAtCleanup(t, srcCfg)
	require.NoError(t, err)
	rowID := seedFullyPurgedAuditChain(t, srcCfg, st, svc)

	archivePath := filepath.Join(t.TempDir(), "pg-backup.tar.gz")
	backupOutput = archivePath
	backupExclusive = false
	out, err := captureStdout(t, func() error { return runAdminBackup(nil, nil) })
	require.NoError(t, err, "output was:\n%s", out)

	dstDir := t.TempDir()
	chdirTest(t, dstDir)
	configPathFlag = writePostgresBackupRestoreTestConfig(t, dstDir, dstDSN)
	restoreThenWriteThenVerify(t, archivePath, verifyRestoredAuditPostgres)
	dstCfg, err := loadConfig()
	require.NoError(t, err)
	requireAuditIDsFrom(t, dstCfg, rowID)
}
