package core

// project_member_remove_break_glass_race_postgres_test.go — ADMIN-ORDER-TAILS-1 item 1.
// Break-glass activation (grantBreakGlassTx) inserted a project user_roles row without
// the member's user row, so an activation committed while RemoveProjectMember sat
// between its read and its bulk delete was deleted with no role.removed row. Both take
// the project's admin-guard key, so the window opens when the activation's named-lock
// connection is lost (NAMEDLOCK-OVERLAP-2); replica B calls activateBreakGlassLocked,
// the part of ActivateBreakGlass after that key, to model it. Two replicas on one
// PostgreSQL schema; replica A is paused before its bulk user_roles DELETE.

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

func TestRemoveProjectMember_ConcurrentBreakGlass_EveryDeletedGrantHasOneRow_Postgres(t *testing.T) {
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
	actor := models.User{Username: "bg-race-admin", Email: "bg-race-admin@example.com", IsActive: true, AccountState: AccountActive}
	require.NoError(t, setupDB.Create(&actor).Error)
	grantRolesAssignAt(t, c1, setupDB, Scope{}, &actor)
	user := models.User{Username: "bg-race-member", Email: "bg-race-member@example.com", IsActive: true, AccountState: AccountActive}
	require.NoError(t, setupDB.Create(&user).Error)
	role := models.Role{Name: "bg-race-developer"}
	require.NoError(t, setupDB.Create(&role).Error)
	emergency := models.Role{Name: "bg-race-emergency"}
	require.NoError(t, setupDB.Create(&emergency).Error)
	require.NoError(t, setupDB.Create(&models.UserRole{UserID: user.ID, RoleID: role.ID, ProjectID: proj}).Error)
	require.NoError(t, setupDB.Create(&models.UserRole{UserID: user.ID, RoleID: role.ID, ProjectID: proj, EnvironmentID: env}).Error)

	sp := newSyncPoint(t, db0, "RemoveProjectMember", "delete", "user_roles")
	sp.arm()

	ctx := context.Background()
	done := make(chan error, 1)
	go func() { done <- c0.RemoveProjectMember(ctx, actor.ID, proj, user.ID) }()
	require.True(t, sp.waitArrive(syncPointArrivalTimeout), "replica A never reached its bulk delete")

	// Replica B activates break-glass for the member while A sits before its
	// delete. Serialized by the member's row (the fix), B waits for A's
	// transaction, so it runs in its own goroutine and A is released after a
	// grace period either way. B then re-checks membership in its own
	// transaction (INFOSEC-LIVENESS-RECHECK-1, C11) and is refused: the removal
	// committed first, so the removed member gets no emergency role.
	bDone := make(chan error, 1)
	go func() {
		now := time.Now()
		_, err := c1.activateBreakGlassLocked(ctx, user.ID, proj, &emergency, "INC-1 break-glass during removal",
			now, now.Add(time.Hour), storage.Scope{ProjectID: proj})
		bDone <- err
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
	require.ErrorIs(t, errB, ErrBreakGlassNotProjectMember, "replica B's activation for a member removed before it committed")
	t.Logf("replica B finished while A was paused: %v", bFinished)

	var left int64
	require.NoError(t, setupDB.Model(&models.UserRole{}).Where("user_id = ?", user.ID).Count(&left).Error)
	var removed []models.AuditEvent
	require.NoError(t, setupDB.Where("event_type = ?", EventRoleRemoved).Order("id").Find(&removed).Error)
	descs := make([]string, 0, len(removed))
	for _, r := range removed {
		descs = append(descs, r.Description)
	}
	require.Zero(t, left, "the refused activation granted nothing and the removal deleted both seeded grants")
	const granted = 2 // two seeded; replica B's activation is refused
	assert.Len(t, removed, granted-int(left),
		"one role.removed row per grant the removal deleted (%d granted, %d left): %v", granted, left, descs)
}
