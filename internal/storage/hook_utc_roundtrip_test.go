// hook_utc_roundtrip_test.go — a local-time value saved through the real
// storage comes back as UTC, because GORM runs the model's BeforeSave hook
// (G81 UTC normalization). The hook's own unit tests call it directly; this
// one goes through CreateStorage, so it fails if GORM stops finding the hook.
package storage

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// TestBeforeSaveHook_LocalTimeStoredAsUTC_SQLite saves a break-glass
// activation whose CreatedAt and ExpiresAt are in UTC-5 and checks both the
// stored text (SQLite compares timestamps as strings, so a mixed offset breaks
// range queries) and the value read back through the storage.
func TestBeforeSaveHook_LocalTimeStoredAsUTC_SQLite(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()

	path := filepath.Join(t.TempDir(), "hook-utc.db")
	cfg := &config.Config{}
	cfg.Storage.Type = "local"
	cfg.Storage.Database.Path = path
	st, err := createStorageClosedAtCleanup(t, cfg)
	require.NoError(t, err)
	ctx := context.Background()

	loc := time.FixedZone("UTC-5", -5*60*60)
	created := time.Date(2026, 3, 15, 10, 30, 0, 0, loc)
	expires := created.Add(time.Hour)
	a, err := st.CreateBreakGlassActivation(ctx, &models.BreakGlassActivation{
		ProjectID: 2, UserID: 10, RoleID: 3, RoleName: "editor", State: "active",
		CreatedAt: created, ExpiresAt: &expires,
	})
	require.NoError(t, err)

	raw, err := gorm.Open(sqlite.Open(path), &gorm.Config{})
	require.NoError(t, err)
	rawDB, err := raw.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = rawDB.Close() })
	var text struct{ CreatedAt, ExpiresAt string }
	require.NoError(t, raw.Raw("SELECT CAST(created_at AS TEXT) AS created_at, CAST(expires_at AS TEXT) AS expires_at FROM break_glass_activations WHERE id = ?", a.ID).Scan(&text).Error)
	require.Contains(t, text.CreatedAt, "15:30:00", "created_at stored as %q: the BeforeSave hook did not convert it to UTC", text.CreatedAt)
	require.NotContains(t, text.CreatedAt, "-05", "created_at stored as %q", text.CreatedAt)
	require.Contains(t, text.ExpiresAt, "16:30:00", "expires_at stored as %q: the BeforeSave hook did not convert it to UTC", text.ExpiresAt)
	require.NotContains(t, text.ExpiresAt, "-05", "expires_at stored as %q", text.ExpiresAt)

	got, err := st.GetBreakGlassActivation(ctx, a.ID)
	require.NoError(t, err)
	require.True(t, created.Equal(got.CreatedAt), "instant changed: %v vs %v", got.CreatedAt, created)
	_, off := got.CreatedAt.Zone()
	require.Zero(t, off, "CreatedAt read back as %v, want UTC", got.CreatedAt)
}
