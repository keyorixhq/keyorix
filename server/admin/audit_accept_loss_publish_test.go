package admin

// ANCHOR-TAILS-L7: `admin audit accept-loss` writes a checkpoint of its own
// (the reseal). With audit.anchor_publication.dir configured it is published
// there the way a server publishes its checkpoints, so a restore of a backup
// from before the acceptance, checked with --anchor-dir against that
// directory, sees the acceptance instead of an anchor directory that ends
// before it. Real backup, real accept-loss and real restore, SQLite and
// PostgreSQL (KEYORIX_TEST_PG_DSN).

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// srcDB is a raw handle on the source database, to damage it behind
// keyorix's back.
func (e *raEnv) srcDB(t *testing.T) *gorm.DB {
	t.Helper()
	if e.backend == "postgres" {
		return pgAdminRawOpen(t, e.srcDSN)
	}
	db, err := gorm.Open(sqlite.Open(filepath.Join(e.srcDir, "secrets.db")), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	t.Cleanup(func() {
		if s, err := db.DB(); err == nil {
			_ = s.Close()
		}
	})
	return db
}

func TestAcceptLoss_PublishesItsCheckpoint_RestoreAnchorDirSeesIt(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		e.events(t, 10)
		e.checkpoint(t)
		archive := e.backup(t) // from before the acceptance: it holds no seal

		require.NoError(t, e.srcDB(t).Exec("DELETE FROM audit_events WHERE id = 4").Error)
		resetAcceptLossFlags(t)
		acceptLossFlags(5)
		acceptLossConfirm = true
		configPathFlag = e.srcCfgPath
		cfg, err := loadConfig()
		require.NoError(t, err)
		dir := t.TempDir()
		cfg.Audit.AnchorPublication.Dir = dir
		req, err := acceptLossRequest()
		require.NoError(t, err)
		out, err := captureStdout(t, func() error {
			return acceptLoss(context.Background(), cfg, e.st, e.ckptKey, e.keyVersion(t), req)
		})
		require.NoError(t, err, "accept-loss output:\n%s", out)

		cp, err := e.st.LatestAuditCheckpoint(context.Background())
		require.NoError(t, err)
		name, err := auditverify.AnchorFileName(&auditverify.ExternalAnchorBundle{ChainedEvents: cp.ChainedEvents, HeadID: uint64(cp.HeadID),
			HeadHash: cp.HeadHash, KeyVersion: cp.KeyVersion, Signature: cp.Signature})
		require.NoError(t, err)
		anchor := filepath.Join(dir, name)
		_, err = os.Stat(anchor)
		require.NoError(t, err, "accept-loss published its checkpoint #%d into audit.anchor_publication.dir; output:\n%s", cp.ID, out)
		assert.Contains(t, out, "Published the new checkpoint to "+anchor)

		setRestoreAnchorDirs(t, dir)
		_, err = e.restore(t, archive)
		require.Error(t, err, "a restore of a backup from before the acceptance must see the accept-loss checkpoint")
		assert.Contains(t, err.Error(), anchor)
		assert.Contains(t, err.Error(), "seal list this archive does not hold")
		e.requireNothingRestored(t)
	})
}

// A directory accept-loss cannot write into does not undo the acceptance:
// it says the checkpoint was not published and what to run.
func TestAcceptLoss_PublicationFailure_WarnsAndStillAccepts(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a 0500 directory")
	}
	raRun(t, func(t *testing.T, e *raEnv) {
		e.events(t, 10)
		e.checkpoint(t)
		require.NoError(t, e.srcDB(t).Exec("DELETE FROM audit_events WHERE id = 4").Error)
		resetAcceptLossFlags(t)
		acceptLossFlags(5)
		acceptLossConfirm = true
		configPathFlag = e.srcCfgPath
		cfg, err := loadConfig()
		require.NoError(t, err)
		dir := t.TempDir()
		require.NoError(t, os.Chmod(dir, 0o500))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		cfg.Audit.AnchorPublication.Dir = dir
		req, err := acceptLossRequest()
		require.NoError(t, err)
		out, err := captureStdout(t, func() error {
			return acceptLoss(context.Background(), cfg, e.st, e.ckptKey, e.keyVersion(t), req)
		})
		require.NoError(t, err, "a failed publication never fails the acceptance; output:\n%s", out)
		assert.Contains(t, out, "Accepted: seal #1")
		assert.Contains(t, out, "WARNING: the new checkpoint was NOT published to "+dir)
		assert.Contains(t, out, "admin audit export-checkpoint --output "+dir)
		ents, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Empty(t, ents)
		assert.False(t, strings.Contains(out, "Published the new checkpoint"))
	})
}
