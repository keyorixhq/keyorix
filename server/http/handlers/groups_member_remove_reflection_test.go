package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestRemoveGroupMember_StorageErrorNamingLastMemberIsNotReflected
// (HANDLER-ERRTEXT-MATCH-1): RemoveGroupMember sent the error text as a 409 whenever
// it contained "refusing to remove the last member", a phrase core never produces, so
// the branch fired only for a foreign (storage) text and reflected it verbatim.
func TestRemoveGroupMember_StorageErrorNamingLastMemberIsNotReflected(t *testing.T) {
	const detail = "driver-detail-0e9b"
	fw := newFoldWorld(t)
	g := &models.Group{Name: "errtext-group"}
	require.NoError(t, fw.db.Create(g).Error)
	require.NoError(t, fw.db.Create(&models.UserGroup{UserID: fw.admin.ID, GroupID: g.ID}).Error)
	h, err := NewGroupHandler(fw.cs)
	require.NoError(t, err)

	fw.faulty.Arm(&faultstorage.FaultSpec{Method: "RemoveUserFromGroup", NthCall: 1, Kind: faultstorage.KindError,
		Err: errors.New("pq: refusing to remove the last member row " + detail)})
	defer fw.faulty.Arm(nil)
	w := httptest.NewRecorder()
	h.RemoveGroupMember(w, suReq(http.MethodDelete, "", map[string]string{"id": suID(g.ID), "userId": suID(fw.admin.ID)}))
	require.True(t, fw.faulty.Fired(), "the storage fault must fire: %s", w.Body.String())
	assert.NotContains(t, w.Body.String(), detail, "the storage error's text reached the client")
	assert.NotEqual(t, http.StatusConflict, w.Code, "a storage failure is not a refusal")
}

// TestRemoveGroupMember_LastAdminRefusalIs409: the last-administrator guards' typed
// refusal is the 409, with the sentinel's fixed sentence.
func TestRemoveGroupMember_LastAdminRefusalIs409(t *testing.T) {
	fw := newFoldWorld(t)
	g := &models.Group{Name: "errtext-group-guard"}
	require.NoError(t, fw.db.Create(g).Error)
	require.NoError(t, fw.db.Create(&models.UserGroup{UserID: fw.admin.ID, GroupID: g.ID}).Error)
	h, err := NewGroupHandler(fw.cs)
	require.NoError(t, err)

	fw.faulty.Arm(&faultstorage.FaultSpec{Method: "RemoveUserFromGroup", NthCall: 1, Kind: faultstorage.KindError,
		Err: fmt.Errorf("guarded removal (driver-detail-0e9b): %w", corestorage.ErrWouldStrandLastAdmin)})
	defer fw.faulty.Arm(nil)
	w := httptest.NewRecorder()
	h.RemoveGroupMember(w, suReq(http.MethodDelete, "", map[string]string{"id": suID(g.ID), "userId": suID(fw.admin.ID)}))
	require.True(t, fw.faulty.Fired())
	assert.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), core.ErrLastAdminGroupGuard.Error())
	assert.NotContains(t, w.Body.String(), "driver-detail-0e9b")
}
