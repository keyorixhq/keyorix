package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// CORE-ERRORS-TAILS-1 item 1 (#5312): a user or role deleted between core's read and
// its write used to reach storage's RowsAffected == 0 branch, which answered an untyped
// error, so REST classified the vanished row as a 500. The storage branches now wrap
// storage.ErrUserNotFound / storage.ErrRoleNotFound, so the loser answers 404 like a
// sequential request for the missing id. The row is removed right after the handler's own
// read, which is the order a concurrent DELETE commits in.

func racingCoreS1(t *testing.T, db *gorm.DB, hooks *storagetest.StoreHooks) *core.KeyorixCore {
	t.Helper()
	return core.NewKeyorixCore(storagetest.Hooked(store.NewLocalStorage(db), hooks))
}

func seedRaceVictimUser(t *testing.T, db *gorm.DB) uint {
	t.Helper()
	victim := &models.User{Username: "race-victim", UsernameFolded: "race-victim", Email: "race-victim@example.com", EmailFolded: "race-victim@example.com", IsActive: true}
	require.NoError(t, db.Create(victim).Error)
	return victim.ID
}

// vanishAfterUserRead hard-deletes the victim right after core's own GetUser of it.
func vanishAfterUserRead(t *testing.T, db *gorm.DB, victimID uint) *storagetest.StoreHooks {
	t.Helper()
	return &storagetest.StoreHooks{
		GetUser: func(next corestorage.Storage, ctx context.Context, id uint) (*models.User, error) {
			u, err := next.GetUser(ctx, id)
			if err == nil && id == victimID {
				require.NoError(t, db.Unscoped().Delete(&models.User{}, victimID).Error)
			}
			return u, err
		},
	}
}

func TestDeleteRole_RoleDeletedConcurrentlyAnswers404(t *testing.T) {
	cs, db := freshCoreS12WithAdmin(t)
	_ = cs
	victim := &models.Role{Name: "doomed-role", Description: "about to be deleted"}
	require.NoError(t, db.Create(victim).Error)

	racing := racingCoreS1(t, db, &storagetest.StoreHooks{
		GetRole: func(next corestorage.Storage, ctx context.Context, id uint) (*models.Role, error) {
			role, err := next.GetRole(ctx, id)
			if err == nil && id == victim.ID {
				require.NoError(t, db.Unscoped().Delete(&models.Role{}, victim.ID).Error)
			}
			return role, err
		},
	})

	id := fmt.Sprintf("%d", victim.ID)
	req := withUserCtx(withChiParam(httptest.NewRequest(http.MethodDelete, "/api/v1/roles/"+id, nil), "id", id))
	w := httptest.NewRecorder()
	NewRBACHandler(racing).DeleteRole(w, req)

	assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
}

func TestSuspendUser_UserDeletedConcurrentlyAnswers404(t *testing.T) {
	_, db := freshCoreS12WithAdmin(t)
	victimID := seedRaceVictimUser(t, db)
	racing := racingCoreS1(t, db, vanishAfterUserRead(t, db, victimID))
	uh, err := NewUserHandler(racing)
	require.NoError(t, err)

	id := fmt.Sprintf("%d", victimID)
	req := withUserCtx(withChiParam(httptest.NewRequest(http.MethodPost, "/api/v1/users/"+id+"/suspend", nil), "id", id))
	w := httptest.NewRecorder()
	uh.SuspendUser(w, req)

	assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
}

func TestDeleteUser_UserDeletedConcurrentlyAnswers404(t *testing.T) {
	_, db := freshCoreS12WithAdmin(t)
	victimID := seedRaceVictimUser(t, db)
	racing := racingCoreS1(t, db, vanishAfterUserRead(t, db, victimID))
	uh, err := NewUserHandler(racing)
	require.NoError(t, err)

	id := fmt.Sprintf("%d", victimID)
	req := withUserCtx(withChiParam(httptest.NewRequest(http.MethodDelete, "/api/v1/users/"+id, nil), "id", id))
	w := httptest.NewRecorder()
	uh.DeleteUser(w, req)

	assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
}
