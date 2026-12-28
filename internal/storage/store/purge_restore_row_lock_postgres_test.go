// purge_restore_row_lock_postgres_test.go — C8 (FABLE-INFOSEC-RACE-1): a Restore* that
// runs on another connection while a Purge*Before is between its child deletes and its
// final parent delete must not succeed on a hollow parent. PostgreSQL only: under READ
// COMMITTED every purge statement re-reads the parent's deleted_at, so without a row
// lock the children deleted before the restore are gone and the parent, re-checked
// after it, stays. SQLite has a single writer and cannot interleave this way. The #276
// tests (concurrency_purge_restore_race_test.go) only restore before the FIRST delete.
package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// purgeRacePools creates a throwaway schema, migrates models into it and returns two
// independent pools on it: the purge runs on the first, the restore on the second.
func purgeRacePools(t *testing.T, all ...any) (*gorm.DB, *gorm.DB) {
	t.Helper()
	dsn := requirePostgresDSN(t)
	var suffix [6]byte
	_, err := rand.Read(suffix[:])
	require.NoError(t, err)
	schema := "purge_lock_" + hex.EncodeToString(suffix[:])
	admin, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: gormlogger.Discard})
	require.NoError(t, err)
	require.NoError(t, admin.Exec("CREATE SCHEMA "+schema).Error)
	t.Cleanup(func() {
		_ = admin.Exec("DROP SCHEMA IF EXISTS " + schema + " CASCADE").Error
		if a, e := admin.DB(); e == nil {
			_ = a.Close()
		}
	})
	a := openPGPoolInSchema(t, dsn, schema)
	require.NoError(t, a.AutoMigrate(all...))
	return a, openPGPoolInSchema(t, dsn, schema)
}

// restoreBeforeParentDelete starts restore on the other pool right before poolA deletes
// from table (after every child delete of the purge) and gives it a moment to finish.
// A restore still running then is blocked behind the purge, the outcome the row lock
// is for; the purge carries on and the restore's result arrives on the channel.
func restoreBeforeParentDelete(t *testing.T, poolA *gorm.DB, table string, restore func() error) (fired *bool, result <-chan error) {
	t.Helper()
	var once sync.Once
	f := false
	done := make(chan error, 1)
	require.NoError(t, poolA.Callback().Delete().Before("gorm:delete").Register("c8:"+table, func(tx *gorm.DB) {
		if tx.Statement.Table != table {
			return
		}
		once.Do(func() {
			f = true
			started := make(chan error, 1)
			go func() { started <- restore() }()
			select {
			case e := <-started:
				done <- e
			case <-time.After(500 * time.Millisecond):
				go func() { done <- <-started }()
			}
		})
	}))
	return &f, done
}

func awaitRestore(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case e := <-result:
		return e
	case <-time.After(30 * time.Second):
		t.Fatal("restore did not return within 30s of the purge committing")
		return nil
	}
}

// TestPurgeDeletedUsersBefore_ConcurrentRestoreWaitsAndFindsNoUser_Postgres: the purge
// locks the eligible users rows first, so a RestoreUser that arrives mid-purge waits,
// then answers not found; the user and every row it owned are gone. Without the lock the
// restore succeeded and the live user had lost its role grant, its group membership and
// every UserPurgeCascades row (second factor, IdP link, memberships, ...).
func TestPurgeDeletedUsersBefore_ConcurrentRestoreWaitsAndFindsNoUser_Postgres(t *testing.T) {
	poolA, poolB := purgeRacePools(t, append([]any{&models.User{}, &models.UserRole{}, &models.UserGroup{}, &models.ShareRecord{},
		&models.PersonalAccessToken{}, &models.Session{}, &models.SecretACL{}}, userPurgeCascadeModels()...)...)
	lsA, lsB := NewLocalStorage(poolA), NewLocalStorage(poolB)
	ctx := context.Background()
	u := &models.User{Username: "race-me", Email: "race@example.test"}
	require.NoError(t, poolA.Create(u).Error)
	require.NoError(t, poolA.Create(&models.UserRole{UserID: u.ID, RoleID: 1}).Error)
	require.NoError(t, poolA.Create(&models.UserGroup{UserID: u.ID, GroupID: 1}).Error)
	seeded := map[string]string{"user_roles": "user_id", "user_groups": "user_id"}
	for _, c := range UserPurgeCascades() {
		seedRowReferencing(t, poolA, c.Model, c.Column, u.ID)
		seeded[c.Table] = c.Column
	}
	require.NoError(t, poolA.Model(&models.User{}).Where("id = ?", u.ID).Update("deleted_at", time.Now().UTC().AddDate(0, 0, -40)).Error)

	fired, result := restoreBeforeParentDelete(t, poolA, "users", func() error { return lsB.RestoreUser(ctx, u.ID) })
	n, err := lsA.PurgeDeletedUsersBefore(ctx, time.Now().UTC().AddDate(0, 0, -30))
	require.NoError(t, err)
	require.True(t, *fired, "the restore hook never ran: the purge did not reach its users delete")
	restoreErr := awaitRestore(t, result)

	var live int64
	require.NoError(t, poolB.Unscoped().Model(&models.User{}).Where("id = ?", u.ID).Count(&live).Error)
	var survivors []string
	for table, col := range seeded {
		var c int64
		require.NoError(t, poolB.Table(table).Where(col+" = ?", u.ID).Count(&c).Error)
		if c != 0 {
			survivors = append(survivors, table)
		}
	}
	require.NoErrorf(t, ignoreNotFound(restoreErr, storage.ErrUserNotFound), "restore failed for another reason")
	require.Falsef(t, restoreErr == nil, "RestoreUser reported success mid-purge (user row present=%d, purge counted %d): "+
		"the purge had already deleted the user's grants and owned rows, so the restored account is hollow", live, n)
	require.Equal(t, int64(1), n, "the purge removes the user")
	require.Zero(t, live, "the users row is gone")
	require.Empty(t, survivors, "no row of the purged user remains")
}

// TestPurgeDeletedProjectsBefore_ConcurrentRestoreWaitsAndFindsNoProject_Postgres: as
// above for projects. RestoreProject locks the project row before any child update, so
// with the purge holding that lock it waits, then answers not found. Without the lock
// it revived the project after its role grants, memberships and dynamic-secret configs
// were deleted.
func TestPurgeDeletedProjectsBefore_ConcurrentRestoreWaitsAndFindsNoProject_Postgres(t *testing.T) {
	poolA, poolB := purgeRacePools(t, append([]any{&models.Environment{}, &models.SecretNode{}, &models.ShareRecord{},
		&models.SecretACL{}, &models.AccessRequest{}, &models.Group{}}, projectPurgeModels()...)...)
	lsA, lsB := NewLocalStorage(poolA), NewLocalStorage(poolB)
	ctx := context.Background()
	require.NoError(t, poolA.Create(&models.Project{ID: 1, Name: "race-me"}).Error)
	require.NoError(t, poolA.Create(&models.UserRole{UserID: 1, RoleID: 1, ProjectID: 1}).Error)
	require.NoError(t, poolA.Create(&models.ProjectMembership{ProjectID: 1, UserID: 1}).Error)
	require.NoError(t, poolA.Create(&models.DynamicSecretConfig{ProjectID: 1, Name: "cfg", BackendType: "postgres", Disabled: true}).Error)
	require.NoError(t, poolA.Unscoped().Model(&models.Project{}).Where("id = ?", 1).Update("deleted_at", time.Now().UTC().AddDate(0, 0, -40)).Error)

	fired, result := restoreBeforeParentDelete(t, poolA, "projects", func() error { _, _, e := lsB.RestoreProject(ctx, 1); return e })
	n, err := lsA.PurgeDeletedProjectsBefore(ctx, time.Now().UTC().AddDate(0, 0, -30))
	require.NoError(t, err)
	require.True(t, *fired, "the restore hook never ran: the purge did not reach its projects delete")
	restoreErr := awaitRestore(t, result)

	var live, roles, members, cfgs int64
	require.NoError(t, poolB.Unscoped().Model(&models.Project{}).Where("id = ?", 1).Count(&live).Error)
	require.NoError(t, poolB.Model(&models.UserRole{}).Where("project_id = ?", 1).Count(&roles).Error)
	require.NoError(t, poolB.Model(&models.ProjectMembership{}).Where("project_id = ?", 1).Count(&members).Error)
	require.NoError(t, poolB.Model(&models.DynamicSecretConfig{}).Where("project_id = ?", 1).Count(&cfgs).Error)
	require.NoErrorf(t, ignoreNotFound(restoreErr, storage.ErrProjectNotFound), "restore failed for another reason")
	require.Falsef(t, restoreErr == nil, "RestoreProject reported success mid-purge (project row present=%d, purge counted %d, "+
		"role grants left=%d, memberships left=%d, dynamic configs left=%d): the restored project is hollow", live, n, roles, members, cfgs)
	require.Equal(t, int64(1), n, "the purge removes the project")
	require.Zero(t, live+roles+members+cfgs, "the project and its grants, memberships and configs are gone")
}

// ignoreNotFound returns nil for nil or for an error wrapping sentinel, err otherwise.
func ignoreNotFound(err, sentinel error) error {
	if err == nil || errors.Is(err, sentinel) {
		return nil
	}
	return err
}
