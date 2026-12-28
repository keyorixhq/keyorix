package store

// INFOSEC-LIVENESS-RECHECK-1 (FABLE-INFOSEC-RACE-1 C13, C1, decision D-3 (a)): the
// role grant (assignUserRole) and the dynamic-secret config enable
// (TransitionDynamicSecretConfigDisabled to enabled) re-check their project, and the
// grant its environment, with lockLiveParent inside their own transaction
// (INV-STORE-21). Each case runs on SQLite and, with KEYORIX_TEST_PG_DSN set, on
// PostgreSQL.

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
)

var livenessRecheckModels = []any{
	&models.Project{}, &models.Environment{}, &models.User{}, &models.Role{},
	&models.UserRole{}, &models.DynamicSecretConfig{}, &models.Group{}, &models.GroupRole{},
}

// forEachLivenessRecheckDialect runs fn on a fresh SQLite store and, when
// KEYORIX_TEST_PG_DSN is set, on a PostgreSQL store in its own schema. Each store
// has live project 1 with live environment 1, user 1 and role 1.
func forEachLivenessRecheckDialect(t *testing.T, fn func(t *testing.T, ls *LocalStorage)) {
	t.Run("sqlite", func(t *testing.T) {
		db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
		require.NoError(t, err)
		sqlDB, err := db.DB()
		require.NoError(t, err)
		sqlDB.SetMaxOpenConns(1)
		fn(t, seedLivenessRecheckStore(t, db))
	})
	t.Run("postgres", func(t *testing.T) {
		dsn := os.Getenv("KEYORIX_TEST_PG_DSN")
		if dsn == "" {
			t.Skip("KEYORIX_TEST_PG_DSN not set — PostgreSQL leg")
		}
		schema := "liveness_recheck_test"
		admin, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
		require.NoError(t, err)
		require.NoError(t, admin.Exec("DROP SCHEMA IF EXISTS "+schema+" CASCADE").Error)
		require.NoError(t, admin.Exec("CREATE SCHEMA "+schema).Error)
		t.Cleanup(func() {
			_ = admin.Exec("DROP SCHEMA IF EXISTS " + schema + " CASCADE").Error
			if sqlDB, e := admin.DB(); e == nil {
				_ = sqlDB.Close()
			}
		})
		db, err := gorm.Open(postgres.Open(pgdsn.PGSearchPathDSN(dsn, schema)), &gorm.Config{})
		require.NoError(t, err)
		t.Cleanup(func() {
			if sqlDB, e := db.DB(); e == nil {
				_ = sqlDB.Close()
			}
		})
		fn(t, seedLivenessRecheckStore(t, db))
	})
}

func seedLivenessRecheckStore(t *testing.T, db *gorm.DB) *LocalStorage {
	t.Helper()
	require.NoError(t, db.AutoMigrate(livenessRecheckModels...))
	require.NoError(t, db.Create(&models.Project{ID: 1, Name: "live"}).Error)
	require.NoError(t, db.Create(&models.Environment{ID: 1, ProjectID: 1, Name: "prod"}).Error)
	require.NoError(t, db.Create(&models.User{ID: 1, Username: "u1", Email: "u1@example.test", IsActive: true}).Error)
	require.NoError(t, db.Create(&models.Role{ID: 1, Name: "project_viewer"}).Error)
	return NewLocalStorage(db)
}

func countUserRoles(t *testing.T, ls *LocalStorage) int64 {
	t.Helper()
	var n int64
	require.NoError(t, ls.db.Model(&models.UserRole{}).Where("user_id = ?", 1).Count(&n).Error)
	return n
}

func TestAssignRole_RefusesDeletedOrMissingScopeParent(t *testing.T) {
	forEachLivenessRecheckDialect(t, func(t *testing.T, ls *LocalStorage) {
		ctx := context.Background()
		require.NoError(t, ls.db.Delete(&models.Project{}, 1).Error)

		cases := []struct {
			name  string
			scope storage.Scope
		}{
			{"soft-deleted project", storage.Scope{ProjectID: 1}},
			{"environment under a soft-deleted project", storage.Scope{ProjectID: 1, EnvironmentID: 1}},
			{"project that never existed", storage.Scope{ProjectID: 77}},
		}
		for _, tc := range cases {
			err := ls.AssignRole(ctx, 1, 1, tc.scope)
			require.Error(t, err, tc.name)
			require.True(t, errors.Is(err, storage.ErrParentDeleted), "%s: got %v", tc.name, err)
			err = ls.AssignRoleWithExpiry(ctx, 1, 1, tc.scope, time.Now().Add(time.Hour))
			require.True(t, errors.Is(err, storage.ErrParentDeleted), "%s (with expiry): got %v", tc.name, err)
		}
		require.Zero(t, countUserRoles(t, ls), "every refused grant is rolled back")
	})
}

// The group grant applies the same refusal as the user grant (REVIEW-6166 LOW-3).
func TestAssignRoleToGroup_RefusesDeletedOrMissingScopeParent(t *testing.T) {
	forEachLivenessRecheckDialect(t, func(t *testing.T, ls *LocalStorage) {
		ctx := context.Background()
		require.NoError(t, ls.db.Create(&models.Group{ID: 1, Name: "g1", NameFolded: "g1"}).Error)
		require.NoError(t, ls.db.Delete(&models.Project{}, 1).Error)

		cases := []struct {
			name  string
			scope storage.Scope
		}{
			{"soft-deleted project", storage.Scope{ProjectID: 1}},
			{"environment under a soft-deleted project", storage.Scope{ProjectID: 1, EnvironmentID: 1}},
			{"project that never existed", storage.Scope{ProjectID: 77}},
		}
		for _, tc := range cases {
			err := ls.AssignRoleToGroup(ctx, 1, 1, tc.scope)
			require.Error(t, err, tc.name)
			require.True(t, errors.Is(err, storage.ErrParentDeleted), "%s: got %v", tc.name, err)
			err = ls.AssignRoleToGroupWithExpiry(ctx, 1, 1, tc.scope, time.Now().Add(time.Hour))
			require.True(t, errors.Is(err, storage.ErrParentDeleted), "%s (with expiry): got %v", tc.name, err)
		}
		var n int64
		require.NoError(t, ls.db.Model(&models.GroupRole{}).Where("group_id = ?", 1).Count(&n).Error)
		require.Zero(t, n, "every refused group grant is rolled back")
	})
}

func TestAssignRole_RefusesSoftDeletedEnvironmentUnderLiveProject(t *testing.T) {
	forEachLivenessRecheckDialect(t, func(t *testing.T, ls *LocalStorage) {
		require.NoError(t, ls.db.Delete(&models.Environment{}, 1).Error)
		err := ls.AssignRole(context.Background(), 1, 1, storage.Scope{ProjectID: 1, EnvironmentID: 1})
		require.True(t, errors.Is(err, storage.ErrParentDeleted), "got %v", err)
		require.Zero(t, countUserRoles(t, ls))
	})
}

// Negative: global, live-project and live-environment grants are unchanged.
func TestAssignRole_LiveScopesStillGrant(t *testing.T) {
	forEachLivenessRecheckDialect(t, func(t *testing.T, ls *LocalStorage) {
		ctx := context.Background()
		require.NoError(t, ls.AssignRole(ctx, 1, 1, storage.Scope{}))
		require.NoError(t, ls.AssignRole(ctx, 1, 1, storage.Scope{ProjectID: 1}))
		require.NoError(t, ls.AssignRoleWithExpiry(ctx, 1, 1, storage.Scope{ProjectID: 1, EnvironmentID: 1}, time.Now().Add(time.Hour)))
		require.Equal(t, int64(3), countUserRoles(t, ls))
	})
}

func TestTransitionDynamicSecretConfigDisabled_EnableRechecksProject(t *testing.T) {
	forEachLivenessRecheckDialect(t, func(t *testing.T, ls *LocalStorage) {
		ctx := context.Background()
		cfg, err := ls.CreateDynamicSecretConfig(ctx, &models.DynamicSecretConfig{
			Name: "app-db", ProjectID: 1, EnvironmentID: 1, BackendType: "postgres", Disabled: true,
		})
		require.NoError(t, err)
		require.NoError(t, ls.db.Delete(&models.Project{}, 1).Error)

		// Enable under the deleted project: refused, the row stays disabled.
		cfg.Disabled = false
		ok, err := ls.TransitionDynamicSecretConfigDisabled(ctx, cfg, true)
		require.False(t, ok)
		require.True(t, errors.Is(err, storage.ErrParentDeleted), "got %v", err)
		var row models.DynamicSecretConfig
		require.NoError(t, ls.db.First(&row, cfg.ID).Error)
		require.True(t, row.Disabled, "the refused enable is rolled back")

		// Disable under the deleted project: never gated (the kill switch).
		require.NoError(t, ls.db.Model(&models.DynamicSecretConfig{}).Where("id = ?", cfg.ID).Update("disabled", false).Error)
		cfg.Disabled = true
		ok, err = ls.TransitionDynamicSecretConfigDisabled(ctx, cfg, false)
		require.NoError(t, err)
		require.True(t, ok)
		require.NoError(t, ls.db.First(&row, cfg.ID).Error)
		require.True(t, row.Disabled)
	})
}

// Negative: enable under a live project, and a lost compare-and-set, are unchanged.
func TestTransitionDynamicSecretConfigDisabled_LiveProjectUnchanged(t *testing.T) {
	forEachLivenessRecheckDialect(t, func(t *testing.T, ls *LocalStorage) {
		ctx := context.Background()
		cfg, err := ls.CreateDynamicSecretConfig(ctx, &models.DynamicSecretConfig{
			Name: "app-db", ProjectID: 1, EnvironmentID: 1, BackendType: "postgres", Disabled: true,
		})
		require.NoError(t, err)
		cfg.Disabled = false
		ok, err := ls.TransitionDynamicSecretConfigDisabled(ctx, cfg, true)
		require.NoError(t, err)
		require.True(t, ok)
		// The row is enabled now: a second enable from "disabled" matches nothing.
		ok, err = ls.TransitionDynamicSecretConfigDisabled(ctx, cfg, true)
		require.NoError(t, err)
		require.False(t, ok)
	})
}
