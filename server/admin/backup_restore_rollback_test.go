// backup_restore_rollback_test.go exercises design-b3-backup-v2.md §6.3's
// rollback protection through admin restore's real cobra RunE, the same
// shape backup_restore_integration_test.go uses for the round-trip case.
//
// Not t.Parallel() (this package's convention, see that file's own doc
// comment) -- these tests mutate package-level cobra flag vars.
package admin

import (
	"context"
	"fmt"
	"os"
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

// seedRollbackTestArchive takes a real v2 backup of a fresh encrypted local/sqlite install and returns
// the archive's path and the audit high-water mark (certified chain length) it records. With
// events >= 0 the install first logs that many audit events and writes a signed checkpoint; with
// events < 0 it never ran a checkpoint, so the archive records no high-water at all and the returned
// mark is 0. The caller's working directory and --config are restored before it returns, so a
// restore target set up first stays in place.
func seedRollbackTestArchive(t *testing.T, dir string, events int) (archivePath string, highWater int64) {
	t.Helper()
	origWD, err := os.Getwd()
	require.NoError(t, err)
	origCfg := configPathFlag
	origOut := backupOutput
	defer func() {
		_ = os.Chdir(origWD)
		configPathFlag = origCfg
		backupOutput = origOut
	}()

	const pass = "test-passphrase-1234"
	t.Setenv("KEYORIX_MASTER_PASSWORD", pass)
	srcDir := t.TempDir()
	chdirTest(t, srcDir)
	encCfg := &config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}
	svc := encryption.NewService(encCfg, srcDir)
	require.NoError(t, svc.Initialize(pass))
	configPathFlag = writeBackupRestoreTestConfig(t, srcDir, filepath.Join(srcDir, "secrets.db"))
	srcCfg, err := loadConfig()
	require.NoError(t, err)
	st, err := createStorageClosedAtCleanup(t, srcCfg) // creates + migrates the source DB
	require.NoError(t, err)

	if events >= 0 {
		ctx := context.Background()
		key, keyID, ok := svc.AuditCheckpointKey()
		require.True(t, ok, "the KEK-derived audit checkpoint key must be available")
		c := core.NewKeyorixCore(st)
		c.SetAuditCheckpointKey(key, keyID)
		success := true
		for range events {
			require.NoError(t, st.LogAuditEvent(ctx, &models.AuditEvent{
				EventType: "secret.read", Description: "rollback test event", Success: &success, EventTime: time.Now().UTC(),
			}))
		}
		_, _, err = c.WriteAuditCheckpoint(ctx)
		require.NoError(t, err)
		db, oerr := storage.OpenGormDB(srcCfg)
		require.NoError(t, oerr)
		var meta models.SystemMetadata
		require.NoError(t, db.Where("key = ?", auditHighWaterMetadataKey).Take(&meta).Error)
		closeGormDB(db)
		cp, _, parsed := auditverify.ParseHighWater(meta.Value)
		require.True(t, parsed)
		highWater = cp.ChainedEvents
	}

	archivePath = filepath.Join(dir, "backup.tar.gz")
	backupOutput = archivePath
	require.NoError(t, runAdminBackup(nil, nil))
	return archivePath, highWater
}

// setUpRollbackRestoreTarget prepares a fresh restore-target directory (config + chdir) and returns
// its config path and DB path. The config names the same relative key-file paths the seeded archive
// was taken from, as restore requires.
func setUpRollbackRestoreTarget(t *testing.T) (cfgPath, dbPath string) {
	t.Helper()
	t.Setenv("KEYORIX_MASTER_PASSWORD", "test-passphrase-1234")
	dstDir := t.TempDir()
	chdirTest(t, dstDir)
	dbPath = filepath.Join(dstDir, "secrets.db")
	cfgPath = writeBackupRestoreTestConfig(t, dstDir, dbPath)
	return cfgPath, dbPath
}

// TestAdminRestore_RefusesRollback_WithoutOverride is the exact repro this
// item was opened for: a backup taken at a lower audit high-water mark than
// this host has already progressed past must be refused, and refused BEFORE
// anything is written to disk -- not silently restored with the newer state
// undone.
func TestAdminRestore_RefusesRollback_WithoutOverride(t *testing.T) {
	resetBackupRestoreFlags(t)

	cfgPath, dbPath := setUpRollbackRestoreTarget(t)
	configPathFlag = cfgPath

	// This host has already certified 100 audit events (e.g. a revocation
	// recorded after the backup below was taken).
	var hw int64
	restoreInput, hw = seedRollbackTestArchive(t, t.TempDir(), 10)
	witnessPath := auditverify.WitnessPath(dbPath)
	hostCP := &auditverify.Checkpoint{ChainedEvents: hw + 90, HeadID: 5, HeadHash: "bb", KeyVersion: "v1"}
	_, err := auditverify.WriteWitnessIfHigher(witnessPath, auditverify.EncodeHighWater(hostCP, "sig"))
	require.NoError(t, err)

	restoreOverwriteExisting = false
	restoreAllowRollback = false
	restoreMaxEntryBytes = 0
	restoreMaxTotalBytes = 0

	err = runAdminRestore(nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "refusing to restore")
	require.Contains(t, err.Error(), "90 event(s) BEHIND")

	_, statErr := os.Stat(dbPath)
	require.True(t, os.IsNotExist(statErr), "a refused restore must not have written the database file at all")
}

// TestAdminRestore_AllowsRollback_WithOverride proves --allow-rollback lets
// the exact scenario above proceed, and that doing so writes an explicit
// audit event recording the override and the size of the gap, once the
// restored chain is writable again (design-b3-backup-v2.md §6.2: "there is
// no silent, warning-only path").
func TestAdminRestore_AllowsRollback_WithOverride(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())

	cfgPath, dbPath := setUpRollbackRestoreTarget(t)
	configPathFlag = cfgPath

	var hw int64
	restoreInput, hw = seedRollbackTestArchive(t, t.TempDir(), 10)
	witnessPath := auditverify.WitnessPath(dbPath)
	hostCP := &auditverify.Checkpoint{ChainedEvents: hw + 90, HeadID: uint64(hw) + 90, HeadHash: "bb", KeyVersion: "v1"}
	_, err := auditverify.WriteWitnessIfHigher(witnessPath, auditverify.EncodeHighWater(hostCP, "sig"))
	require.NoError(t, err)

	restoreOverwriteExisting = false
	restoreAllowRollback = true
	restoreMaxEntryBytes = 0
	restoreMaxTotalBytes = 0

	err = runAdminRestore(nil, nil)
	require.NoError(t, err)

	_, statErr := os.Stat(dbPath)
	require.NoError(t, statErr, "an allowed rollback restore must actually write the database file")

	cfg, err := config.Load(cfgPath)
	require.NoError(t, err)
	st, err := createStorageClosedAtCleanup(t, cfg)
	require.NoError(t, err)
	action := "admin.restore_rollback_override"
	events, _, err := st.GetAuditLogs(context.Background(), &corestorage.AuditFilter{Action: &action})
	require.NoError(t, err)
	require.Len(t, events, 1, "exactly one override audit event must be written")
	require.Contains(t, events[0].Description, fmt.Sprintf("through audit event #%d (archive head #%d)", hw+90, hw))
}

// TestAdminRestore_FreshHost_NoWitness_Proceeds proves the legitimate
// bootstrap case (design-b3-backup-v2.md §6.3): a target with no witness
// file at all (a genuinely fresh host, or the first restore ever run here)
// has nothing to compare against, so restore proceeds without
// --allow-rollback -- and the witness file is created afterward so a
// SUBSEQUENT restore on this same host IS protected.
func TestAdminRestore_FreshHost_NoWitness_Proceeds(t *testing.T) {
	resetBackupRestoreFlags(t)

	cfgPath, dbPath := setUpRollbackRestoreTarget(t)
	configPathFlag = cfgPath

	witnessPath := auditverify.WitnessPath(dbPath)
	_, statErr := os.Stat(witnessPath)
	require.True(t, os.IsNotExist(statErr), "sanity: no witness file must exist yet on this fresh target")

	var hw int64
	restoreInput, hw = seedRollbackTestArchive(t, t.TempDir(), 10)
	restoreOverwriteExisting = false
	restoreAllowRollback = false
	restoreMaxEntryBytes = 0
	restoreMaxTotalBytes = 0

	require.NoError(t, runAdminRestore(nil, nil))

	cp, _, found, err := auditverify.ReadWitness(witnessPath)
	require.NoError(t, err)
	require.True(t, found, "restore must write the witness file for a fresh host, protecting the NEXT restore here")
	require.Equal(t, hw, cp.ChainedEvents)
}

// TestAdminRestore_NewerOrEqualArchive_Proceeds proves the archive-at-least-
// as-current case: no rollback is happening, so restore proceeds normally
// without needing --allow-rollback.
func TestAdminRestore_NewerOrEqualArchive_Proceeds(t *testing.T) {
	resetBackupRestoreFlags(t)

	cfgPath, dbPath := setUpRollbackRestoreTarget(t)
	configPathFlag = cfgPath

	var hw int64
	restoreInput, hw = seedRollbackTestArchive(t, t.TempDir(), 10)
	witnessPath := auditverify.WitnessPath(dbPath)
	hostCP := &auditverify.Checkpoint{ChainedEvents: hw, HeadID: 1, HeadHash: "aa", KeyVersion: "v1"}
	_, err := auditverify.WriteWitnessIfHigher(witnessPath, auditverify.EncodeHighWater(hostCP, "sig"))
	require.NoError(t, err)

	// Archive is at the SAME high-water mark (10) -- not behind.
	restoreOverwriteExisting = false
	restoreAllowRollback = false
	restoreMaxEntryBytes = 0
	restoreMaxTotalBytes = 0

	require.NoError(t, runAdminRestore(nil, nil))
	_, statErr := os.Stat(dbPath)
	require.NoError(t, statErr)
}

// TestAdminRestore_NoRecordedHighWater_TreatedAsBehind proves an old-format
// archive (no AuditHighWater ever recorded -- predates this feature, or the
// source install had never written a checkpoint) is treated as ChainedEvents
// 0 against a target that HAS progressed, refusing by default rather than
// assuming the unknown quantity is safe.
func TestAdminRestore_NoRecordedHighWater_TreatedAsBehind(t *testing.T) {
	resetBackupRestoreFlags(t)

	cfgPath, dbPath := setUpRollbackRestoreTarget(t)
	configPathFlag = cfgPath

	witnessPath := auditverify.WitnessPath(dbPath)
	hostCP := &auditverify.Checkpoint{ChainedEvents: 5, HeadID: 1, HeadHash: "aa", KeyVersion: "v1"}
	_, err := auditverify.WriteWitnessIfHigher(witnessPath, auditverify.EncodeHighWater(hostCP, "sig"))
	require.NoError(t, err)

	// -1 tells seedRollbackTestArchive to leave AuditHighWater unset.
	restoreInput, _ = seedRollbackTestArchive(t, t.TempDir(), -1)
	restoreOverwriteExisting = false
	restoreAllowRollback = false
	restoreMaxEntryBytes = 0
	restoreMaxTotalBytes = 0

	err = runAdminRestore(nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "refusing to restore")
}

// TestAdminRestore_LiteralRepro_NoCheckpointNoWitness_RefusesOverwrite is the
// EXACT sequence design-b3-backup-v2.md #6.3 was opened to close, reproduced
// with no test-only shortcuts: back up (nothing has happened on the target
// host yet, so there is no witness file at all), create a real audit event
// on the TARGET host's own database (standing in for a revoked credential),
// then attempt to restore that older backup over it with --overwrite-
// existing. No checkpoint ever ran (the witness file never got the chance to
// observe the new event) -- the ONLY signal available is the destination
// database's own LIVE audit_events count, read moments before this restore
// would have overwritten it. Without readExistingDatabaseAuditEventCount,
// this restore would proceed silently (confirmed as this test's own red-
// proof, see the PR body) -- with it, the destination's live state alone is
// enough to refuse.
func TestAdminRestore_LiteralRepro_NoCheckpointNoWitness_RefusesOverwrite(t *testing.T) {
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())

	cfgPath, dbPath := setUpRollbackRestoreTarget(t)
	configPathFlag = cfgPath

	// The backup was taken from a fresh install -- no checkpoint had ever
	// run, so its manifest carries no recorded high-water at all.
	restoreInput, _ = seedRollbackTestArchive(t, t.TempDir(), -1)

	// The target host's OWN database has since recorded a real audit event
	// (e.g. a credential revocation) -- with NO checkpoint run afterward, so
	// nothing ever touched a witness file.
	witnessPath := auditverify.WitnessPath(dbPath)
	_, statErr := os.Stat(witnessPath)
	require.True(t, os.IsNotExist(statErr), "sanity: no witness file exists -- no checkpoint ever ran")

	cfg, err := config.Load(cfgPath)
	require.NoError(t, err)
	st, err := createStorageClosedAtCleanup(t, cfg) // creates + migrates the target DB for real
	require.NoError(t, err)
	success := true
	require.NoError(t, st.LogAuditEvent(context.Background(), &models.AuditEvent{
		EventType:   "user.revoked",
		Description: "simulated credential revocation after the backup was taken",
		Success:     &success,
		EventTime:   time.Now(),
	}))

	restoreOverwriteExisting = true   // the target DB now genuinely exists and is non-empty
	restoreReplaceExistingData = true // and holds data: reach the rollback check
	restoreAllowRollback = false
	restoreMaxEntryBytes = 0
	restoreMaxTotalBytes = 0

	err = runAdminRestore(nil, nil)
	require.Error(t, err, "the destination database's own live audit event must be enough to refuse, "+
		"with no witness file and no checkpoint involved at all")
	require.Contains(t, err.Error(), "refusing to restore")
}
