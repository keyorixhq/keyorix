package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestCreateUpdateGroup_StorageErrorWithValidationPrefixIsNotReflected
// (HANDLER-ERRTEXT-MATCH-1): only core's typed group-request refusal
// (storage.ErrInvalidGroupRequest) is CreateGroup's / UpdateGroup's 400.
func TestCreateUpdateGroup_StorageErrorWithValidationPrefixIsNotReflected(t *testing.T) {
	const detail = "driver-detail-b07c"
	t.Run("CreateGroup", func(t *testing.T) {
		fw := newFoldWorld(t)
		h, err := NewGroupHandler(fw.cs)
		require.NoError(t, err)
		fw.faulty.Arm(&faultstorage.FaultSpec{Method: "CreateGroup", NthCall: 1, Kind: faultstorage.KindError, Err: validationPrefixedStorageError(detail)})
		defer fw.faulty.Arm(nil)
		w := httptest.NewRecorder()
		h.CreateGroup(w, suReq(http.MethodPost, `{"name":"errtext-group-new"}`, nil))
		require.True(t, fw.faulty.Fired(), "the storage fault must fire: %s", w.Body.String())
		assert.NotContains(t, w.Body.String(), detail, "the storage error's text reached the client")
		assert.NotEqual(t, http.StatusBadRequest, w.Code, "a storage failure is not a bad request")
	})
	t.Run("UpdateGroup", func(t *testing.T) {
		fw := newFoldWorld(t)
		g := &models.Group{Name: "errtext-group-upd", NameFolded: "errtext-group-upd"}
		require.NoError(t, fw.db.Create(g).Error)
		h, err := NewGroupHandler(fw.cs)
		require.NoError(t, err)
		fw.faulty.Arm(&faultstorage.FaultSpec{Method: "UpdateGroupFields", NthCall: 1, Kind: faultstorage.KindError, Err: validationPrefixedStorageError(detail)})
		defer fw.faulty.Arm(nil)
		w := httptest.NewRecorder()
		h.UpdateGroup(w, suReq(http.MethodPut, `{"description":"changed"}`, map[string]string{"id": suID(g.ID)}))
		require.True(t, fw.faulty.Fired(), "the storage fault must fire: %s", w.Body.String())
		assert.NotContains(t, w.Body.String(), detail, "the storage error's text reached the client")
		assert.NotEqual(t, http.StatusBadRequest, w.Code, "a storage failure is not a bad request")
	})
}
