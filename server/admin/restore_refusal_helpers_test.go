// restore_refusal_helpers_test.go: fixtures for the refused-restore tests
// (restore_refusal_audit_test.go, restore_archive_rotation_protocol_test.go):
// real archives from `admin backup`, repacked or re-recorded, restored over a
// target with or without an audit chain. Event type and reason classes are
// spelled as literals: they are the record's wire contract.
//
// Not t.Parallel(): package-level cobra flag vars and chdir.
package admin

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// restoreRefusedEventWire is the audit event type of a refused restore.
const restoreRefusedEventWire = "admin.restore_refused"

func refusalTestSetup(t *testing.T) {
	t.Helper()
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", populatedTargetPassphrase)
}

// refusalTestHost is the host name the record must carry.
func refusalTestHost(t *testing.T) string {
	t.Helper()
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "unknown"
	}
	return h
}

// recordRotationProtocol upserts the DEK rotation protocol marker, as a server
// start of a binary implementing that protocol records it.
func recordRotationProtocol(t *testing.T, db *gorm.DB, value string) {
	t.Helper()
	require.NoError(t, db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "key"}},
		DoUpdates: clause.AssignmentColumns([]string{"value"}),
	}).Create(&models.SystemMetadata{Key: encryption.DEKRotationProtocolKey, Value: value}).Error)
}

// refusalSQLiteArchive backs up a SQLite deployment whose database records
// protocol (none when empty) and returns the archive bytes.
func refusalSQLiteArchive(t *testing.T, protocol string) []byte {
	t.Helper()
	srcDir := t.TempDir()
	chdirTest(t, srcDir)
	initTargetKeys(t, srcDir)
	configPathFlag = writeBackupRestoreTestConfig(t, srcDir, filepath.Join(srcDir, "secrets.db"))
	srcCfg, err := loadConfig()
	require.NoError(t, err)
	_, err = createStorageClosedAtCleanup(t, srcCfg)
	require.NoError(t, err)
	if protocol != "" {
		withConfigDB(t, srcCfg, func(db *gorm.DB) { recordRotationProtocol(t, db, protocol) })
	}
	serveFirstAuditTick(t, srcCfg)
	path := filepath.Join(t.TempDir(), "backup.tar.gz")
	backupOutput = path
	out, err := captureStdout(t, func() error { return runAdminBackup(nil, nil) })
	require.NoError(t, err, "backup output:\n%s", out)
	b, err := os.ReadFile(path) // #nosec G304 -- this test's own backup output
	require.NoError(t, err)
	return b
}

// refusalPostgresArchive backs up a PostgreSQL deployment whose database
// records protocol (none when empty) and returns the archive bytes.
func refusalPostgresArchive(t *testing.T, srcDSN, protocol string) []byte {
	t.Helper()
	srcDir := t.TempDir()
	chdirTest(t, srcDir)
	initTargetKeys(t, srcDir)
	configPathFlag = writePostgresBackupRestoreTestConfig(t, srcDir, srcDSN)
	srcCfg, err := loadConfig()
	require.NoError(t, err)
	st, err := storage.NewStorageFactory().CreateStorage(srcCfg)
	require.NoError(t, err)
	t.Cleanup(func() { closeTestStorage(st) })
	if protocol != "" {
		recordRotationProtocol(t, pgAdminRawOpen(t, srcDSN), protocol)
	}
	serveFirstAuditTick(t, srcCfg)
	path := filepath.Join(t.TempDir(), "src-backup.tar.gz")
	backupOutput = path
	backupExclusive = false
	out, err := captureStdout(t, func() error { return runAdminBackup(nil, nil) })
	require.NoError(t, err, "output was:\n%s", out)
	b, err := os.ReadFile(path) // #nosec G304 -- this test's own backup output
	require.NoError(t, err)
	return b
}

// refusalSQLiteTarget makes a restore target directory and config. withChain
// gives it key files and a migrated database (an audit chain to record in);
// otherwise it is empty, the usual fresh-host restore target.
func refusalSQLiteTarget(t *testing.T, withChain bool) (cfg *config.Config, dbPath string) {
	t.Helper()
	dir := t.TempDir()
	chdirTest(t, dir)
	dbPath = filepath.Join(dir, "secrets.db")
	configPathFlag = writeBackupRestoreTestConfig(t, dir, dbPath)
	cfg, err := loadConfig()
	require.NoError(t, err)
	if withChain {
		initTargetKeys(t, dir)
		_, err = createStorageClosedAtCleanup(t, cfg)
		require.NoError(t, err)
	}
	return cfg, dbPath
}

// refusalPostgresTarget makes a PostgreSQL restore target on a fresh
// database; withChain gives it key files and the migrated schema.
func refusalPostgresTarget(t *testing.T, base string, withChain bool) (dstDSN string) {
	t.Helper()
	dstDSN = pgAdminIsolatedDatabaseDSN(t, base)
	dstDir := t.TempDir()
	chdirTest(t, dstDir)
	configPathFlag = writePostgresBackupRestoreTestConfig(t, dstDir, dstDSN)
	if withChain {
		initTargetKeys(t, dstDir)
		dstCfg, err := loadConfig()
		require.NoError(t, err)
		_, err = createStorageClosedAtCleanup(t, dstCfg)
		require.NoError(t, err)
	}
	return dstDSN
}

// runRefusalRestore restores archive over the current target (overwriting its
// key files and its data, no --allow-rollback) and returns its stdout, its
// stderr and its error.
func runRefusalRestore(t *testing.T, archive []byte) (stdout, stderr string, err error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input.tar.gz")
	require.NoError(t, os.WriteFile(path, archive, 0o600))
	restoreInput = path
	restoreOverwriteExisting = true
	restoreReplaceExistingData = true
	restoreAllowRollback = false
	restoreMaxEntryBytes, restoreMaxTotalBytes = 0, 0
	stderr = captureStderr(t, func() {
		stdout, err = captureStdout(t, func() error { return runAdminRestore(nil, nil) })
	})
	return stdout, stderr, err
}

// repackArchive rewrites archive entry by entry: edit (when not nil) may
// change an entry's data, and extra entries are appended after the last one.
func repackArchive(t *testing.T, archive []byte, edit func(name string, data []byte) []byte, extra map[string][]byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(archive))
	require.NoError(t, err)
	tr := tar.NewReader(zr)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		data, err := io.ReadAll(tr)
		require.NoError(t, err)
		if edit != nil {
			data = edit(hdr.Name, data)
		}
		hdr.Size = int64(len(data))
		require.NoError(t, tw.WriteHeader(hdr))
		_, err = tw.Write(data)
		require.NoError(t, err)
	}
	for name, data := range extra {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data))}))
		_, err = tw.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

// editManifestField sets one top-level MANIFEST.json field.
func editManifestField(t *testing.T, field string, value any) func(string, []byte) []byte {
	return func(name string, data []byte) []byte {
		if name != "MANIFEST.json" {
			return data
		}
		var m map[string]any
		require.NoError(t, json.Unmarshal(data, &m))
		m[field] = value
		out, err := json.Marshal(m)
		require.NoError(t, err)
		return out
	}
}

// refusalRows returns the refused-restore rows of db.
func refusalRows(t *testing.T, db *gorm.DB) []models.AuditEvent {
	t.Helper()
	var rows []models.AuditEvent
	require.NoError(t, db.Where("event_type = ?", restoreRefusedEventWire).Find(&rows).Error)
	return rows
}

// requireOneRefusalRow asserts exactly one refused-restore row, of class, by
// admin_cli, marked failed, naming the host and quoting nothing of the
// refusal's error text or the archive path.
func requireOneRefusalRow(t *testing.T, rows []models.AuditEvent, class string, refusal error) {
	t.Helper()
	require.Len(t, rows, 1, "a refused restore must leave exactly one %s row", restoreRefusedEventWire)
	row := rows[0]
	require.Contains(t, row.Description, "("+class+")")
	require.Contains(t, row.Description, refusalTestHost(t))
	require.Equal(t, adminActorType, row.ActorType)
	require.NotNil(t, row.Success)
	require.False(t, *row.Success)
	require.NotContains(t, row.Description, restoreInput, "the row must not quote the archive path")
	require.NotContains(t, row.Description, refusal.Error(), "the row must not quote the refusal's error text")
}
