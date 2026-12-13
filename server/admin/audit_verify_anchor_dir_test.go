package admin

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlitedialect "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// verifyAuditExitCode is the exit code runVerifyAudit's error carries (0 for nil).
func verifyAuditExitCode(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 0
	}
	ec, ok := errors.AsType[*exitCodeError](err)
	require.True(t, ok, "verify-audit returned an error without an exit code: %v", err)
	return ec.code
}

// The issue's scenario through the command (#5249): the database file is put
// back to an older, self-consistent copy while no server runs. The key alone
// reads VALID; --anchor-dir with the server's publication directory reads
// BROKEN (exit 1).
func TestVerifyAudit_AnchorDir_WholeFileRollback_Broken(t *testing.T) {
	resetVerifyAuditAndExportFlags(t)
	origDirs := verifyAuditAnchorDirs
	t.Cleanup(func() { verifyAuditAnchorDirs = origDirs })
	verifyAuditAnchorDirs = nil

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "keyorix.db")
	anchors := filepath.Join(dir, "anchors")
	require.NoError(t, os.Mkdir(anchors, 0o700))
	seedCheckpointedDB(t, dbPath)
	snap, err := os.ReadFile(dbPath)
	require.NoError(t, err)

	db, err := gorm.Open(sqlitedialect.Open(dbPath), &gorm.Config{})
	require.NoError(t, err)
	local := store.NewLocalStorage(db)
	c := core.NewKeyorixCore(local)
	c.SetAuditCheckpointKey(offlineAnchorTestKey, "v1")
	c.SetAuditAnchorPublisher(auditanchor.New(anchors))
	tr := true
	for range 5 {
		require.NoError(t, local.LogAuditEvent(t.Context(), &models.AuditEvent{EventType: "secret.read", Success: &tr, ActorType: "user"}))
	}
	_, wrote, err := c.WriteAuditCheckpoint(t.Context())
	require.NoError(t, err)
	require.True(t, wrote)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())

	require.NoError(t, os.WriteFile(dbPath, snap, 0o600)) // the rollback, no server running
	verifyAuditDBPath = dbPath
	verifyAuditKeyFile = writeOfflineAnchorTestKeyFile(t, dir)
	require.Equal(t, 0, verifyAuditExitCode(t, runVerifyAudit(nil, nil)), "test premise: the key alone cannot see the rollback")

	verifyAuditAnchorDirs = []string{anchors, anchors + "/"} // a repeat is read once
	require.Equal(t, 1, verifyAuditExitCode(t, runVerifyAudit(nil, nil)), "--anchor-dir must report the rolled-back trail BROKEN")

	verifyAuditAnchorDirs = []string{filepath.Join(dir, "missing")}
	err = runVerifyAudit(nil, nil)
	require.Equal(t, 3, verifyAuditExitCode(t, err), "a missing anchor directory is an input error, never read as empty")
	require.ErrorContains(t, err, "not treated as empty")

	verifyAuditAnchorDirs = []string{anchors}
	verifyAuditAnchorFile = filepath.Join(dir, "any.json")
	require.NoError(t, os.WriteFile(verifyAuditAnchorFile, []byte(`{}`), 0o600))
	err = runVerifyAudit(nil, nil)
	require.Equal(t, 3, verifyAuditExitCode(t, err))
}
