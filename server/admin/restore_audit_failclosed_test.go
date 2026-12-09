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
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/restorejournal"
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

// TestAdminRestore_RollbackOverrideAuditOutage_KeepsJournalUntilRecorded covers the event #4720 names
// as the one that must never be lost: admin.restore_rollback_override, the only record that the
// restore undid later revocations. An outage of just that event, hit after the restored database is
// in place, must keep the journal and fail the run; --recover then writes the event.
func TestAdminRestore_RollbackOverrideAuditOutage_KeepsJournalUntilRecorded(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	cfgPath, dbPath := setUpRollbackRestoreTarget(t)
	configPathFlag = cfgPath
	cfg, err := config.Load(cfgPath)
	require.NoError(t, err)

	var hw int64
	restoreInput, hw = seedRollbackTestArchive(t, t.TempDir(), 10)
	hostCP := &auditverify.Checkpoint{ChainedEvents: hw + 90, HeadID: uint64(hw) + 90, HeadHash: "bb", KeyVersion: "v1"}
	_, err = auditverify.WriteWitnessIfHigher(auditverify.WitnessPath(dbPath), auditverify.EncodeHighWater(hostCP, "sig"))
	require.NoError(t, err)

	restoreOverwriteExisting, restoreAllowRollback = false, true
	restoreMaxEntryBytes, restoreMaxTotalBytes = 0, 0

	orig := restoreStepHook
	t.Cleanup(func() { restoreStepHook = orig })
	restoreStepHook = func(step string) error {
		if step == "installed-4" { // the last entry: the restored database is in place
			withConfigDB(t, cfg, func(db *gorm.DB) { setAuditOutage(t, db, "admin.restore_rollback_override") })
		}
		return nil
	}

	out, err := captureStdout(t, func() error { return runAdminRestore(nil, nil) })
	restoreStepHook = orig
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
		require.Contains(t, evs[0].Description, fmt.Sprintf("through audit event #%d (archive head #%d)", hw+90, hw))
		require.NotContains(t, evs[0].Description, "audit event(s) behind")
		// The retry repeats admin.restore_completed (documented: twice, never zero times).
		require.EqualValues(t, 2, countEventsOfType(t, db, "admin.restore_completed"))
	})
	cp, _, found, err := auditverify.ReadWitness(auditverify.WitnessPath(dbPath))
	require.NoError(t, err)
	require.True(t, found)
	// A sanctioned rollback resets the witness to the restored database (the
	// server never lowers it, 129-C11); the higher one is kept beside it, once
	// although the commit step ran twice.
	require.Equal(t, hw, cp.ChainedEvents, "the witness certifies the restored database")
	kept, err := filepath.Glob(auditverify.WitnessPath(dbPath) + ".pre-restore-*")
	require.NoError(t, err)
	require.Len(t, kept, 1, "the witness from before the restore is moved aside once")
	old, _, found, err := auditverify.ReadWitness(kept[0])
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, hw+90, old.ChainedEvents, "the witness from before the restore is kept, never deleted")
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
