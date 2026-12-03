// restore_audit_failclosed_test.go: #4720 for the restore family. A restore
// whose audit events cannot be written keeps its journal (the server refuses
// to start) until `admin restore --recover` records them; it never reports
// success with the record missing. The outage is real: a trigger on the
// restored database's audit_events table refuses the insert.
//
// Not t.Parallel() (this package's convention): these tests mutate
// package-level cobra flag vars and the working directory.
package admin

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/restorejournal"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// requireRestoreJournalKept asserts a restore failed for its audit record,
// with the journal still in place, so the server refuses to start.
func requireRestoreJournalKept(t *testing.T, cfg *config.Config, err error, out string) {
	t.Helper()
	require.Error(t, err, "a restore whose audit record could not be written must not succeed; output:\n%s", out)
	require.Contains(t, err.Error(), "not recorded in the audit chain")
	require.Contains(t, err.Error(), "admin restore --recover")
	require.Error(t, restorejournal.RefuseIfPresent(cfg), "the journal must be kept so the server refuses to start")
}

// runRestoreRecover runs `admin restore --recover` and returns its output.
func runRestoreRecover(t *testing.T) (string, error) {
	t.Helper()
	restoreRecover = true
	defer func() { restoreRecover = false }()
	return captureStdout(t, func() error { return runAdminRestore(nil, nil) })
}

// TestAdminRestoreV2_AuditOutage_KeepsJournalUntilRecorded covers
// finishRestore's admin.restore_completed write (restore_commit.go, v2 path):
// on main the outage was a printed note and the restore exited 0 with no
// record of it.
func TestAdminRestoreV2_AuditOutage_KeepsJournalUntilRecorded(t *testing.T) {
	f := newOverwriteFixture(t, "sqlite", false)
	cfg := f.config(t)
	orig := restoreStepHook
	t.Cleanup(func() { restoreStepHook = orig })
	restoreStepHook = func(step string) error {
		if step == "installed-4" { // the last entry: the restored database is in place
			f.withDB(t, func(db *gorm.DB) { setAuditOutage(t, db, "") })
		}
		return nil
	}

	out, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
	restoreStepHook = orig
	requireRestoreJournalKept(t, cfg, err, out)
	require.NotContains(t, out, "Restored ", "the restore must not be reported before it is recorded")
	f.withDB(t, func(db *gorm.DB) {
		require.Zero(t, countEventsOfType(t, db, "admin.restore_completed"))
		clearAuditOutage(t, db)
	})

	out, err = runRestoreRecover(t)
	require.NoError(t, err, "recover output:\n%s", out)
	require.NoError(t, restorejournal.RefuseIfPresent(cfg))
	f.withDB(t, func(db *gorm.DB) {
		require.EqualValues(t, 1, countEventsOfType(t, db, "admin.restore_completed"))
		require.EqualValues(t, 1, countEventsOfType(t, db, "admin.restore_recovered"))
	})
	require.Equal(t, []string{"in-backup"}, f.projectNames(t))
}

// migratedSQLiteBytes returns the bytes of a fully migrated, empty SQLite
// database, with the audit outage trigger for eventType installed in it.
func migratedSQLiteBytes(t *testing.T, outageEventType string) []byte {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{Storage: config.StorageConfig{Type: "local", Database: config.DatabaseConfig{Path: filepath.Join(dir, "src.db")}}}
	st, err := storage.NewStorageFactory().CreateStorage(cfg)
	require.NoError(t, err)
	closeStorage(st)
	db, err := sql.Open("sqlite", cfg.Storage.Database.Path)
	require.NoError(t, err)
	_, err = db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	require.NoError(t, err)
	_, err = db.Exec(fmt.Sprintf("CREATE TRIGGER %s BEFORE INSERT ON audit_events FOR EACH ROW WHEN NEW.event_type = '%s' "+
		"BEGIN SELECT RAISE(ABORT, 'injected audit outage'); END", auditOutageTrigger, outageEventType))
	require.NoError(t, err)
	_, err = db.Exec("PRAGMA journal_mode=DELETE")
	require.NoError(t, err)
	require.NoError(t, db.Close())
	data, err := os.ReadFile(cfg.Storage.Database.Path) // #nosec G304 -- our own just-created temp file
	require.NoError(t, err)
	return data
}

// TestAdminRestoreV1_RollbackOverrideAuditOutage_KeepsJournalUntilRecorded
// covers restore.go's v1 path and the event #4720 names as the one that must
// never be lost: admin.restore_rollback_override, the only record that the
// restore undid later revocations. On main the v1 path removed its journal
// before writing either event, and the outage was a printed note.
func TestAdminRestoreV1_RollbackOverrideAuditOutage_KeepsJournalUntilRecorded(t *testing.T) {
	resetBackupRestoreFlags(t)
	restoreAcceptUnsignedV1 = true // an unsigned v1 fixture
	require.NoError(t, i18n.InitializeForTesting())
	cfgPath, dbPath := setUpRollbackRestoreTarget(t)
	configPathFlag = cfgPath
	cfg, err := config.Load(cfgPath)
	require.NoError(t, err)

	hostCP := &auditverify.Checkpoint{ChainedEvents: 100, HeadID: 5, HeadHash: "bb", KeyVersion: "v1"}
	_, err = auditverify.WriteWitnessIfHigher(auditverify.WitnessPath(dbPath), auditverify.EncodeHighWater(hostCP, "sig"))
	require.NoError(t, err)

	dbData := migratedSQLiteBytes(t, "admin.restore_rollback_override")
	manifest := buildTestManifest(dbData, nil)
	manifest.AuditHighWater = auditverify.EncodeHighWater(
		&auditverify.Checkpoint{ChainedEvents: 10, HeadID: 1, HeadHash: "aa", KeyVersion: "v1"}, "placeholder-sig")
	restoreInput = filepath.Join(t.TempDir(), "backup.tar.gz")
	require.NoError(t, writeBackupArchive(restoreInput, manifest, dbData, nil))
	restoreOverwriteExisting, restoreAllowRollback = false, true
	restoreMaxEntryBytes, restoreMaxTotalBytes = 0, 0

	out, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
	requireRestoreJournalKept(t, cfg, err, out)
	require.Contains(t, err.Error(), "admin.restore_rollback_override")
	withConfigDB(t, cfg, func(db *gorm.DB) {
		require.EqualValues(t, 1, countEventsOfType(t, db, "admin.restore_completed"))
		require.Zero(t, countEventsOfType(t, db, "admin.restore_rollback_override"))
		clearAuditOutage(t, db)
	})

	out, err = runRestoreRecover(t)
	require.NoError(t, err, "recover output:\n%s", out)
	require.NoError(t, restorejournal.RefuseIfPresent(cfg))
	withConfigDB(t, cfg, func(db *gorm.DB) {
		var evs []models.AuditEvent
		require.NoError(t, db.Where("event_type = ?", "admin.restore_rollback_override").Find(&evs).Error)
		require.Len(t, evs, 1, "--recover must write the override event the failed run could not")
		require.Contains(t, evs[0].Description, "90 audit event(s) behind")
		// The retry repeats admin.restore_completed (documented: twice, never zero times).
		require.EqualValues(t, 2, countEventsOfType(t, db, "admin.restore_completed"))
	})
	cp, _, found, err := auditverify.ReadWitness(auditverify.WitnessPath(dbPath))
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, int64(100), cp.ChainedEvents, "the witness never moves backwards")
}

// TestAdminRestoreRecover_RolledForward_RecoveredEventOutage covers --recover's
// roll-forward record (restore_commit.go's admin.restore_recovered): on main it
// was written after the journal was removed, so an outage lost it with exit 0.
func TestAdminRestoreRecover_RolledForward_RecoveredEventOutage(t *testing.T) {
	f := newOverwriteFixture(t, "sqlite", false)
	cfg := f.config(t)
	orig := restoreStepHook
	t.Cleanup(func() { restoreStepHook = orig })
	restoreStepHook = func(step string) error {
		if step == "finishing" {
			return fmt.Errorf("injected interruption at step finishing")
		}
		return nil
	}
	out, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
	require.Error(t, err, "output:\n%s", out)
	restoreStepHook = orig
	require.Error(t, restorejournal.RefuseIfPresent(cfg), "sanity: the interrupted restore left its journal")

	f.withDB(t, func(db *gorm.DB) { setAuditOutage(t, db, "admin.restore_recovered") })
	out, err = runRestoreRecover(t)
	requireRestoreJournalKept(t, cfg, err, out)
	require.NotContains(t, out, "Rolled forward")
	f.withDB(t, func(db *gorm.DB) {
		require.Zero(t, countEventsOfType(t, db, "admin.restore_recovered"))
		clearAuditOutage(t, db)
	})

	out, err = runRestoreRecover(t)
	require.NoError(t, err, "recover output:\n%s", out)
	require.Contains(t, out, "Rolled forward")
	require.NoError(t, restorejournal.RefuseIfPresent(cfg))
	f.withDB(t, func(db *gorm.DB) {
		require.EqualValues(t, 1, countEventsOfType(t, db, "admin.restore_recovered"))
	})
}

// TestAdminRestoreRecover_Postgres_RolledBack_RecoveredEventOutage covers
// --recover's roll-back record, which only PostgreSQL reaches (its commit point
// is the load transaction): on main it was written after the journal was
// removed. pg-gated.
func TestAdminRestoreRecover_Postgres_RolledBack_RecoveredEventOutage(t *testing.T) {
	f := newOverwriteFixture(t, "postgres", false)
	cfg := f.config(t)
	runRestoreKilledAt(t, f, "loaded") // killed inside the load transaction: never committed
	require.Error(t, restorejournal.RefuseIfPresent(cfg), "sanity: the killed restore left its journal")

	f.withDB(t, func(db *gorm.DB) { setAuditOutage(t, db, "admin.restore_recovered") })
	out, err := runRestoreRecover(t)
	require.Error(t, err, "output:\n%s", out)
	require.Contains(t, err.Error(), "rollback is not recorded in the audit chain")
	require.Error(t, restorejournal.RefuseIfPresent(cfg), "the journal must be kept so the server refuses to start")
	require.False(t, strings.Contains(out, "Rolled back"))
	f.withDB(t, func(db *gorm.DB) {
		require.Zero(t, countEventsOfType(t, db, "admin.restore_recovered"))
		clearAuditOutage(t, db)
	})

	out, err = runRestoreRecover(t)
	require.NoError(t, err, "recover output:\n%s", out)
	require.Contains(t, out, "Rolled back")
	require.NoError(t, restorejournal.RefuseIfPresent(cfg))
	require.Equal(t, f.liveKeys, readOverwriteKeys(t, f.dir))
	require.Equal(t, []string{"after-backup", "in-backup"}, f.projectNames(t))
	f.withDB(t, func(db *gorm.DB) {
		require.EqualValues(t, 1, countEventsOfType(t, db, "admin.restore_recovered"))
	})
}
