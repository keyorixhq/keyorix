// restore_same_host_audit_id_floor_test.go covers #5538: restoring the
// freshest backup onto the host it came from (no --allow-rollback needed, as
// the destination is ahead only by the backup's own admin.backup_created)
// handed the ids the replaced database had already written out again: the
// restore's own events took them with different content, so a row exported
// to a SIEM before the restore and one written after it shared an id.
//
// Driven through the real `admin backup` and `admin restore`. SQLite always;
// Postgres when KEYORIX_TEST_PG_DSN is set. Not t.Parallel(): package-level
// cobra flag vars and chdir.
package admin

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage"
)

type auditIDRow struct {
	ID        int64
	EventType string
}

func readAuditIDRows(t *testing.T) map[int64]string {
	t.Helper()
	cfg, err := loadConfig()
	require.NoError(t, err)
	gdb, err := storage.OpenGormDB(cfg)
	require.NoError(t, err)
	defer closeGormDB(gdb)
	var rows []auditIDRow
	require.NoError(t, gdb.Raw("SELECT id, event_type FROM audit_events ORDER BY id").Scan(&rows).Error)
	out := make(map[int64]string, len(rows))
	for _, r := range rows {
		out[r.ID] = r.EventType
	}
	return out
}

func restoreFreshestBackupOntoSameHost(t *testing.T, writeConfig func(dir string) string) {
	t.Helper()
	chainBackupSource(t, writeConfig, false)

	archive := filepath.Join(t.TempDir(), "freshest.tar.gz")
	code, stdout, stderr := runBackupWithArgs(t, archive)
	require.Equal(t, 0, code, "backup; stdout:\n%s\nstderr:\n%s", stdout, stderr)

	before := readAuditIDRows(t)
	var destinationHead int64
	for id := range before {
		destinationHead = max(destinationHead, id)
	}
	require.Equal(t, "admin.backup_created", before[destinationHead], "test premise: the destination is ahead only by the backup's own bookkeeping event")

	restoreInput = archive
	restoreOverwriteExisting, restoreReplaceExistingData = true, true
	restoreMaxEntryBytes, restoreMaxTotalBytes = 0, 0
	out, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
	require.NoError(t, err, "restore output was:\n%s", out)
	require.NotContains(t, out, "--allow-rollback is in effect", "test premise: not a rollback")

	cfg, err := loadConfig()
	require.NoError(t, err)
	require.NoError(t, auditAdminAction(cfg, "admin.test_after_restore", "one audit write after the restore (test)"))

	after := readAuditIDRows(t)
	var newest int64
	for id, eventType := range after {
		newest = max(newest, id)
		if was, ok := before[id]; ok {
			require.Equal(t, was, eventType, "audit id #%d was %s in the replaced database and is reused by %s after the restore", id, was, eventType)
		} else {
			require.Greater(t, id, destinationHead, "audit id #%d (%s) is below the replaced database's head #%d", id, eventType, destinationHead)
		}
	}
	require.Greater(t, newest, destinationHead, "the restore and the write after it must take ids past the replaced database's head")
}

func TestAdminRestore_FreshestBackupSameHost_NoAuditIDReused_SQLite(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")
	restoreFreshestBackupOntoSameHost(t, sqliteChainConfig(t))
}

func TestAdminRestore_FreshestBackupSameHost_NoAuditIDReused_Postgres(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")
	backupExclusive = false
	restoreFreshestBackupOntoSameHost(t, postgresChainConfig(t))
}
