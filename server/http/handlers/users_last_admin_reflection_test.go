package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestUserDeactivateDelete_StorageErrorNamingLastAdminIsNotReflected
// (HANDLER-ERRTEXT-MATCH-1): UpdateUser (deactivation), DeleteUser and SuspendUser sent the error
// text as a 409 whenever it contained "last install administrator". The last-admin
// guard wraps its storage reads with %w, so a storage error carrying those words was
// reflected verbatim. Only the guard's typed refusal is the 409.
func TestUserDeactivateDelete_StorageErrorNamingLastAdminIsNotReflected(t *testing.T) {
	const detail = "driver-detail-c41d"
	for name, tc := range map[string]struct {
		method, body string
		call         func(*UserHandler, http.ResponseWriter, *http.Request)
	}{
		"UpdateUser":  {http.MethodPut, `{"active":false}`, (*UserHandler).UpdateUser},
		"DeleteUser":  {http.MethodDelete, "", (*UserHandler).DeleteUser},
		"SuspendUser": {http.MethodPost, "", (*UserHandler).SuspendUser},
	} {
		t.Run(name, func(t *testing.T) {
			fw := newFoldWorld(t)
			target, err := fw.local.CreateUser(t.Context(), &models.User{
				Username: "errtext-target", UsernameFolded: "errtext-target", Email: "errtext-target@example.com",
				EmailFolded: "errtext-target@example.com", IsActive: true, AccountState: "active",
			})
			require.NoError(t, err)
			roles, err := fw.local.ListAdminBypassRoleIDs(t.Context())
			require.NoError(t, err)
			require.NotEmpty(t, roles)
			require.NoError(t, fw.local.AssignRole(t.Context(), target.ID, roles[0], corestorage.Scope{}))
			h, err := NewUserHandler(fw.cs)
			require.NoError(t, err)

			fw.faulty.Arm(&faultstorage.FaultSpec{Method: "ListProjectRoleAssignments", NthCall: 1, Kind: faultstorage.KindError,
				Err: errors.New("pq: refusing to scan the last install administrator row " + detail)})
			defer fw.faulty.Arm(nil)
			w := httptest.NewRecorder()
			tc.call(h, w, suReq(tc.method, tc.body, map[string]string{"id": suID(target.ID)}))
			require.True(t, fw.faulty.Fired(), "the storage fault must fire")
			assert.NotContains(t, w.Body.String(), detail, "the storage error's text reached the client")
			assert.NotEqual(t, http.StatusConflict, w.Code, "a storage failure is not the last-admin refusal")
		})
	}
}
