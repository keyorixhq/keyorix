//go:build !windows

// admin_audit_failclosed_test.go: runAuditedAdminAction's contract (#4720):
// audit first, a failure event after a failed action (best effort, pinned
// here), and the action-first order where no audit chain exists yet.
package admin

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// auditedActionTarget is a migrated SQLite database for runAuditedAdminAction.
func auditedActionTarget(t *testing.T) (*config.Config, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "keyorix.db")
	cfg := probeCfg(dbPath)
	_, err := createStorageClosedAtCleanup(t, cfg)
	require.NoError(t, err)
	return cfg, dbPath
}

func eventTypesIn(t *testing.T, dbPath string) []string {
	t.Helper()
	var types []string
	withProbeDB(t, dbPath, func(db *gorm.DB) {
		require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type LIKE ?", "admin.test_action%").Order("id").Pluck("event_type", &types).Error)
	})
	return types
}

func TestRunAuditedAdminAction_AuditOutageRunsNothing(t *testing.T) {
	cfg, dbPath := auditedActionTarget(t)
	withProbeDB(t, dbPath, func(db *gorm.DB) { setAuditOutage(t, db, "") })
	ran := false
	_, err := captureStdout(t, func() error {
		return runAuditedAdminAction(cfg, "admin.test_action", "test action", func() error { ran = true; return nil })
	})
	require.ErrorIs(t, err, errAuditBeforeAction)
	require.Contains(t, err.Error(), "injected audit outage")
	require.False(t, ran)
}

func TestRunAuditedAdminAction_ActionFailureIsRecorded(t *testing.T) {
	cfg, dbPath := auditedActionTarget(t)
	boom := errors.New("action failed")
	_, err := captureStdout(t, func() error {
		return runAuditedAdminAction(cfg, "admin.test_action", "test action", func() error { return boom })
	})
	require.ErrorIs(t, err, boom)
	require.Equal(t, []string{"admin.test_action", "admin.test_action_failed"}, eventTypesIn(t, dbPath))
	withProbeDB(t, dbPath, func(db *gorm.DB) {
		var ev models.AuditEvent
		require.NoError(t, db.Where("event_type = ?", "admin.test_action_failed").First(&ev).Error)
		require.NotNil(t, ev.Success)
		require.False(t, *ev.Success)
		// The row says the action failed, not why (errtext_rows_test.go): the cause is the
		// returned error, printed on the operator's console.
		require.Contains(t, ev.Description, adminActionFailedNote)
		require.NotContains(t, ev.Description, "action failed")
	})
}

// TestRunAuditedAdminAction_FailureEventIsBestEffort pins the one remainder of
// the audit-first order: the action ran and failed, and the failure event
// cannot be written either. The command still fails with both errors; the
// chain keeps the intent event alone.
func TestRunAuditedAdminAction_FailureEventIsBestEffort(t *testing.T) {
	cfg, dbPath := auditedActionTarget(t)
	withProbeDB(t, dbPath, func(db *gorm.DB) { setAuditOutage(t, db, "admin.test_action_failed") })
	boom := errors.New("action failed")
	_, err := captureStdout(t, func() error {
		return runAuditedAdminAction(cfg, "admin.test_action", "test action", func() error { return boom })
	})
	require.ErrorIs(t, err, boom)
	require.Contains(t, err.Error(), "admin.test_action_failed audit event could not be written")
	require.Equal(t, []string{"admin.test_action"}, eventTypesIn(t, dbPath))
}

// TestRunAuditedAdminAction_NoChainYet: with no database yet the action runs
// first, so a refused action leaves no database behind (ATOMIC-OWED-1), and a
// failed write after a successful action still exits non-zero.
func TestRunAuditedAdminAction_NoChainYet(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "keyorix.db")
	cfg := probeCfg(dbPath)

	refused := errors.New("refused")
	_, err := captureStdout(t, func() error {
		return runAuditedAdminAction(cfg, "admin.test_action", "test action", func() error { return refused })
	})
	require.ErrorIs(t, err, refused)
	require.NoFileExists(t, dbPath, "a refused action must not leave a database behind")

	orig := adminAuditStorage
	t.Cleanup(func() { adminAuditStorage = orig })
	adminAuditStorage = func(st corestorage.Storage) corestorage.Storage {
		return faultstorage.NewFaultyStorage(st, &faultstorage.FaultSpec{
			Method: "LogAuditEvent", NthCall: 1, Kind: faultstorage.KindError, Err: errors.New("injected audit outage"),
		})
	}
	ran := false
	_, err = captureStdout(t, func() error {
		return runAuditedAdminAction(cfg, "admin.test_action", "test action", func() error { ran = true; return nil })
	})
	require.True(t, ran)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not recorded in the audit chain")
}
