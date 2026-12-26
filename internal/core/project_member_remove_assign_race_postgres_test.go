package core

// project_member_remove_assign_race_postgres_test.go — AUDIT-TAILS-DEC-3 item 2.
// RemoveProjectMember read the member's grants outside its transaction and then bulk
// deleted every grant of the member in the project. AssignUserRole takes no project
// key, so a grant it committed between that read and the delete was deleted with no
// role.removed row. Two replicas on one PostgreSQL schema; replica A is paused before
// its bulk user_roles DELETE while replica B grants the member another project role.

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

func TestRemoveProjectMember_ConcurrentAssign_EveryDeletedGrantHasOneRow_Postgres(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	dsn := pgIsolatedSchemaDSN(t, pgTestDSN(t))
	setupDB := pgOpen(t, dsn)
	require.NoError(t, setupDB.AutoMigrate(kxstorage.AllModels()...))
	db0, db1 := pgOpen(t, dsn), pgOpen(t, dsn)
	c0 := NewKeyorixCore(localstore.NewLocalStorage(db0))
	c1 := NewKeyorixCore(localstore.NewLocalStorage(db1))

	const (
		proj = uint(7)
		env  = uint(99)
	)
	seedLiveProjects(t, setupDB, proj) // a scoped grant needs a live projects row (INFOSEC-LIVENESS-RECHECK-1)
	require.NoError(t, setupDB.Create(&models.Environment{ID: env, ProjectID: proj, Name: "prod"}).Error)
	actor := models.User{Username: "race-admin", Email: "race-admin@example.com", IsActive: true, AccountState: AccountActive}
	require.NoError(t, setupDB.Create(&actor).Error)
	grantRolesAssignAt(t, c1, setupDB, Scope{}, &actor)
	user := models.User{Username: "race-member", Email: "race-member@example.com", IsActive: true, AccountState: AccountActive}
	require.NoError(t, setupDB.Create(&user).Error)
	role := models.Role{Name: "race-developer"}
	require.NoError(t, setupDB.Create(&role).Error)
	late := models.Role{Name: "race-late-grant"}
	require.NoError(t, setupDB.Create(&late).Error)
	require.NoError(t, setupDB.Create(&models.UserRole{UserID: user.ID, RoleID: role.ID, ProjectID: proj}).Error)
	require.NoError(t, setupDB.Create(&models.UserRole{UserID: user.ID, RoleID: role.ID, ProjectID: proj, EnvironmentID: env}).Error)

	sp := newSyncPoint(t, db0, "RemoveProjectMember", "delete", "user_roles")
	sp.arm()

	ctx := context.Background()
	done := make(chan error, 1)
	go func() { done <- c0.RemoveProjectMember(ctx, actor.ID, proj, user.ID) }()
	require.True(t, sp.waitArrive(syncPointArrivalTimeout), "replica A never reached its bulk delete")

	// Replica B grants the member another project role while A sits before its
	// delete. Serialized by the member's row (the fix), B waits for A's transaction,
	// so it runs in its own goroutine and A is released after a grace period either
	// way; B's grant then lands after the removal and survives it.
	bDone := make(chan error, 1)
	go func() {
		bDone <- c1.AssignUserRole(ctx, actor.ID, user.ID, late.ID, storage.Scope{ProjectID: proj}, false)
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
	require.NoError(t, errB, "replica B's grant")
	t.Logf("replica B finished while A was paused: %v", bFinished)

	var left int64
	require.NoError(t, setupDB.Model(&models.UserRole{}).Where("user_id = ?", user.ID).Count(&left).Error)
	var removed []models.AuditEvent
	require.NoError(t, setupDB.Where("event_type = ?", EventRoleRemoved).Order("id").Find(&removed).Error)
	descs := make([]string, 0, len(removed))
	for _, r := range removed {
		descs = append(descs, r.Description)
	}
	const granted = 3 // two seeded, one by replica B
	assert.Len(t, removed, granted-int(left),
		"one role.removed row per grant the removal deleted (%d granted, %d left): %v", granted, left, descs)
}
