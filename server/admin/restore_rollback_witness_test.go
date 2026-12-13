// restore_rollback_witness_test.go — `admin restore --allow-rollback` resets
// the host witness to the restored database, because the running server never
// lowers it (129-C11): a witness left above a sanctioned rollback would read
// as a rollback on every checkpoint. Not t.Parallel(): package-level flags.
package admin

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

// restoreOverOlderArchive restores an archive of events certified events
// (-1: no mark) with --allow-rollback onto a host whose witness certifies 90
// more, and returns the witness path and the archive's mark.
func restoreOverOlderArchive(t *testing.T, events int) (cfgPath, witnessPath string, hw int64) {
	t.Helper()
	resetBackupRestoreFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	cfgPath, dbPath := setUpRollbackRestoreTarget(t)
	configPathFlag = cfgPath
	restoreInput, hw = seedRollbackTestArchive(t, t.TempDir(), events)
	witnessPath = auditverify.WitnessPath(dbPath)
	hostCP := &auditverify.Checkpoint{ChainedEvents: hw + 90, HeadID: uint64(hw) + 90, HeadHash: "bb", KeyVersion: "v1"}
	_, err := auditverify.WriteWitnessIfHigher(witnessPath, auditverify.EncodeHighWater(hostCP, "sig"))
	require.NoError(t, err)
	restoreOverwriteExisting = false
	restoreAllowRollback = true
	restoreMaxEntryBytes = 0
	restoreMaxTotalBytes = 0
	require.NoError(t, runAdminRestore(nil, nil))
	return cfgPath, witnessPath, hw
}

// The witness certifies the restored archive's mark afterwards, and the
// server's next checkpoint over the restored database raises it without
// recording a rollback.
func TestAdminRestore_AllowRollbackResetsWitnessToArchive(t *testing.T) {
	cfgPath, witnessPath, hw := restoreOverOlderArchive(t, 10)
	w, _, found, err := auditverify.ReadWitness(witnessPath)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, hw, w.ChainedEvents, "the witness certifies the restored database, not the state the operator left")
	kept, err := filepath.Glob(witnessPath + ".pre-restore-*")
	require.NoError(t, err)
	require.Len(t, kept, 1)
	old, _, _, err := auditverify.ReadWitness(kept[0])
	require.NoError(t, err)
	require.Equal(t, hw+90, old.ChainedEvents, "the higher witness is kept beside it")

	cfg, err := config.Load(cfgPath)
	require.NoError(t, err)
	st, err := createStorageClosedAtCleanup(t, cfg)
	require.NoError(t, err)
	svc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, filepath.Dir(cfgPath))
	require.NoError(t, svc.Initialize("test-passphrase-1234"))
	key, keyID, ok := svc.AuditCheckpointKey()
	require.True(t, ok)
	c := core.NewKeyorixCore(st)
	c.SetAuditCheckpointKey(key, keyID)
	c.SetAuditHighWaterWitnessPath(witnessPath)
	ctx := context.Background()
	c.SeedAuditWatermark(ctx)
	cp, written, err := c.WriteAuditCheckpoint(ctx)
	require.NoError(t, err)
	require.True(t, written)
	w, _, _, err = auditverify.ReadWitness(witnessPath)
	require.NoError(t, err)
	require.Equal(t, cp.ChainedEvents, w.ChainedEvents, "the server's checkpoint raised the witness: no rollback was seen")
	require.Greater(t, w.ChainedEvents, hw, "the override event and the checkpoint are certified")
	v, err := c.VerifyAuditChain(ctx)
	require.NoError(t, err)
	require.True(t, v.Valid, v.Reason)
}

// An archive without a mark leaves no witness (the server's first checkpoint
// writes it); the old one is moved aside.
func TestAdminRestore_AllowRollbackWithoutArchiveMarkRemovesWitness(t *testing.T) {
	_, witnessPath, _ := restoreOverOlderArchive(t, -1)
	_, err := os.Stat(witnessPath)
	require.True(t, os.IsNotExist(err), "no witness above the restored database: %v", err)
	kept, err := filepath.Glob(witnessPath + ".pre-restore-*")
	require.NoError(t, err)
	require.Len(t, kept, 1, "the witness from before the restore is kept")
}
