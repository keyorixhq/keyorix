package admin

// RECOVERY-GAPS-NOV-1 item 3 (RUNBOOKS-1 gap 2): what the product does today
// after a break caused by a MODIFIED row, as docs/operator/audit-chain-break-runbook.md
// §7 option 3 and §8 state it. `admin audit accept-loss` seals only rows that
// are gone; for an edited row it refuses even with --confirm, writes nothing,
// and the offline verifier keeps reading BROKEN (there is no chain-segment
// restart; that is a pending product decision, not a missing test).

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	storelib "github.com/keyorixhq/keyorix/internal/storage/store"
)

func TestAcceptLoss_ModifiedRow_RefusedAndStaysBroken(t *testing.T) {
	resetAcceptLossFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	ctx := context.Background()

	dbPath := filepath.Join(t.TempDir(), "secrets.db")
	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{})
	require.NoError(t, err)
	t.Cleanup(func() {
		if s, e := db.DB(); e == nil {
			_ = s.Close()
		}
	})
	require.NoError(t, db.AutoMigrate(&models.AuditEvent{}, &models.AuditCheckpoint{}, &models.SystemMetadata{}, &models.LegalHold{}))
	st := storelib.NewLocalStorage(db)
	ok := true
	for range 10 {
		require.NoError(t, st.LogAuditEvent(ctx, &models.AuditEvent{EventType: "secret.read", Description: "read",
			Success: &ok, ActorType: "test", EventTime: time.Now().UTC()}))
	}
	c := core.NewKeyorixCore(st)
	c.SetAuditCheckpointKey(acceptLossTestKey, "v1")
	_, _, err = c.WriteAuditCheckpoint(ctx)
	require.NoError(t, err)

	// Edit row 5 in place: no id is missing.
	require.NoError(t, db.Exec("UPDATE audit_events SET description = 'edited' WHERE id = 5").Error)
	cfg := &config.Config{}
	cfg.Storage.Type = "local"
	cfg.Storage.Database.Path = dbPath

	verify := func() *auditverify.Result {
		t.Helper()
		ro, err := auditverify.OpenSQLiteReadOnly(dbPath)
		require.NoError(t, err)
		defer ro.Close() //nolint:errcheck
		r, err := auditverify.Verify(ctx, ro, auditverify.Options{CheckpointKey: acceptLossTestKey})
		require.NoError(t, err)
		return r
	}
	before := verify()
	require.Equal(t, auditverify.VerdictBroken, before.Verdict, before.Reason)
	require.NotNil(t, before.FirstBrokenID, "the verifier must name the edited row")
	require.Equal(t, uint64(5), *before.FirstBrokenID, before.Reason)

	// The id verify-audit names, with --confirm: refused as a modified row.
	acceptLossFlags(5)
	acceptLossConfirm = true
	req, err := acceptLossRequest()
	require.NoError(t, err)
	err = acceptLoss(ctx, cfg, st, acceptLossTestKey, "v1", req)
	require.ErrorIs(t, err, core.ErrAuditLossRefused)
	assert.Contains(t, err.Error(), "a modified row, not a lost one")
	assert.Contains(t, err.Error(), "(see admin audit repair-row)", "the refusal points at the command that repairs a modified row")

	_, found, err := st.GetSystemMetadata(ctx, "audit_seals")
	require.NoError(t, err)
	assert.False(t, found, "a refused acceptance must write no seal")

	after := verify()
	assert.Equal(t, auditverify.VerdictBroken, after.Verdict, "the break stays in every report: %s", after.Reason)
	assert.Equal(t, 1, after.ExitCode())
	require.NotNil(t, after.FirstBrokenID)
	assert.Equal(t, uint64(5), *after.FirstBrokenID)
}
