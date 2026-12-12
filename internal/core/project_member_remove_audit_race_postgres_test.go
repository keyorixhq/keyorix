package core

// project_member_remove_audit_race_postgres_test.go — AUDIT-ROWS-TAILS-2 item 2.
// RemoveProjectMember read the member's grants (ListProjectRoleAssignments) under the
// project's named lock but OUTSIDE its transaction, then wrote one role.removed row per
// grant it had read. A per-role RemoveUserRole of an environment-scoped grant takes no
// project lock, so it can delete and record the same grant between that read and the
// bulk delete; the member removal then recorded it a second time although its own
// delete removed nothing. Two replicas on one PostgreSQL schema; replica A is paused
// before its first user_roles DELETE (after its read) while replica B removes the
// environment-scoped grant to completion.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

func TestRemoveProjectMember_ConcurrentEnvGrantRemoval_OneRowPerGrant_Postgres(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	dsn := pgIsolatedSchemaDSN(t, pgTestDSN(t))
	setupDB := pgOpen(t, dsn)
	require.NoError(t, setupDB.AutoMigrate(kxstorage.AllModels()...))
	db0, db1 := pgOpen(t, dsn), pgOpen(t, dsn)
	c0 := NewKeyorixCore(localstore.NewLocalStorage(db0))
	c1 := NewKeyorixCore(localstore.NewLocalStorage(db1))

	const (
		proj  = uint(7)
		env   = uint(99)
		actor = uint(55)
	)
	user := models.User{Username: "race-member", Email: "race-member@example.com", IsActive: true, AccountState: AccountActive}
	require.NoError(t, setupDB.Create(&user).Error)
	role := models.Role{Name: "race-developer"}
	require.NoError(t, setupDB.Create(&role).Error)
	require.NoError(t, setupDB.Create(&models.UserRole{UserID: user.ID, RoleID: role.ID, ProjectID: proj}).Error)
	require.NoError(t, setupDB.Create(&models.UserRole{UserID: user.ID, RoleID: role.ID, ProjectID: proj, EnvironmentID: env}).Error)

	sp := newSyncPoint(t, db0, "RemoveProjectMember", "delete", "user_roles")
	sp.arm()

	ctx := context.Background()
	done := make(chan error, 1)
	go func() { done <- c0.RemoveProjectMember(ctx, actor, proj, user.ID) }()
	require.True(t, sp.waitArrive(syncPointArrivalTimeout), "replica A never reached its bulk delete")

	// Replica B removes the environment-scoped grant while A sits between its read
	// and its delete. Serialized by the project key (the fix), B waits for A's
	// transaction, so it runs in its own goroutine and A is released after a grace
	// period either way; B then finds the grant already gone.
	bDone := make(chan error, 1)
	go func() {
		bDone <- c1.RemoveUserRole(ctx, actor, user.ID, role.ID, storage.Scope{ProjectID: proj, EnvironmentID: env})
	}()
	var errB error
	bFinished := false
	select {
	case errB = <-bDone:
		bFinished = true
	case <-time.After(2 * time.Second):
	}
	sp.resume()
	require.NoError(t, <-done)
	require.True(t, sp.fired())
	if !bFinished {
		errB = <-bDone
	}
	t.Logf("replica B finished while A was paused: %v; B's error: %v", bFinished, errB)

	var left int64
	require.NoError(t, setupDB.Model(&models.UserRole{}).Where("user_id = ?", user.ID).Count(&left).Error)
	assert.Zero(t, left, "the member's grants are all gone")

	var rows []models.AuditEvent
	require.NoError(t, setupDB.Where("event_type = ?", EventRoleRemoved).Order("id").Find(&rows).Error)
	descs := make([]string, 0, len(rows))
	for _, r := range rows {
		descs = append(descs, r.Description)
	}
	assert.Len(t, rows, 2, "one role.removed row per grant actually deleted (project-level by A, environment-scoped by B): %v", descs)
}
