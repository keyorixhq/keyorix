package store

// CORE-ERRORS-TAILS-1 item 1 (#5312): the user column writes and DeleteRole answered an
// UNTYPED error when their UPDATE/DELETE matched no row, so core, REST and gRPC
// classified a vanished user or role as a 500. They now wrap the typed sentinel the
// neighbouring methods use (GetUser / RestoreUser: storage.ErrUserNotFound; UpdateRole:
// storage.ErrRoleNotFound). Runs on SQLite always and on Postgres when
// KEYORIX_TEST_PG_DSN is set.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// userRoleBackends yields a LocalStorage holding the tables these methods touch, per
// available backend. Postgres gets its own schema so it never collides with another test.
func userRoleBackends(t *testing.T) map[string]func(*testing.T) *LocalStorage {
	t.Helper()
	tables := []any{&models.User{}, &models.Role{}, &models.UserRole{}, &models.GroupRole{}, &models.RolePermission{}}
	return map[string]func(*testing.T) *LocalStorage{
		"sqlite": func(t *testing.T) *LocalStorage {
			return newPartialSecretsDB(t, tables...)
		},
		"postgres": func(t *testing.T) *LocalStorage {
			dsn := requirePostgresDSN(t)
			db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
			require.NoError(t, err)
			schema := "usr_role_nf_" + strings.ToLower(strings.NewReplacer("/", "_", " ", "_").Replace(t.Name()))
			if len(schema) > 60 {
				schema = schema[:60]
			}
			require.NoError(t, db.Exec("DROP SCHEMA IF EXISTS "+schema+" CASCADE").Error)
			require.NoError(t, db.Exec("CREATE SCHEMA "+schema).Error)
			t.Cleanup(func() { _ = db.Exec("DROP SCHEMA IF EXISTS " + schema + " CASCADE").Error })
			sqlDB, err := db.DB()
			require.NoError(t, err)
			// One connection, so SET search_path stays on the session every query uses.
			sqlDB.SetMaxOpenConns(1)
			require.NoError(t, db.Exec("SET search_path TO "+schema).Error)
			require.NoError(t, db.AutoMigrate(tables...))
			return NewLocalStorage(db)
		},
	}
}

func TestMissingUserWrites_AreTypedNotFound(t *testing.T) {
	const missing = uint(4242)
	now := time.Now()
	writes := map[string]func(ctx context.Context, ls *LocalStorage) error{
		"SetAccountState": func(ctx context.Context, ls *LocalStorage) error {
			return ls.SetAccountState(ctx, missing, "suspended", now)
		},
		"SetPasswordHash": func(ctx context.Context, ls *LocalStorage) error {
			return ls.SetPasswordHash(ctx, missing, "hash", now)
		},
		"SetOneTimePasswordExpiry": func(ctx context.Context, ls *LocalStorage) error {
			return ls.SetOneTimePasswordExpiry(ctx, missing, &now, now)
		},
		"UpdateLoginLockoutState": func(ctx context.Context, ls *LocalStorage) error {
			return ls.UpdateLoginLockoutState(ctx, missing, 0, nil, nil, 0)
		},
		"DeleteUser": func(ctx context.Context, ls *LocalStorage) error {
			return ls.DeleteUser(ctx, missing)
		},
	}
	for backend, open := range userRoleBackends(t) {
		t.Run(backend, func(t *testing.T) {
			for name, write := range writes {
				t.Run(name, func(t *testing.T) {
					ls := open(t)
					require.ErrorIs(t, write(context.Background(), ls), storage.ErrUserNotFound)
				})
			}
		})
	}
}

func TestDeleteRole_MissingRoleIsTypedNotFound(t *testing.T) {
	for backend, open := range userRoleBackends(t) {
		t.Run(backend, func(t *testing.T) {
			ls := open(t)
			_, err := ls.DeleteRole(context.Background(), 4242)
			require.ErrorIs(t, err, storage.ErrRoleNotFound)
		})
	}
}
