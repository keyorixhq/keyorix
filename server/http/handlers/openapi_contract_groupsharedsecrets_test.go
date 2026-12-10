package handlers

// GROUP-SHARE-SURFACES-1: GET /api/v1/groups/{id}/shared-secrets is documented in
// openapi.yaml (with the optional data.truncated marker) and its 200 body is
// validated against that schema here.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/http/handlers/contracttest"
)

func TestContractGroupSharedSecrets_ListGroupSharedSecrets(t *testing.T) {
	cs, db := freshCoreS12WithAdmin(t)
	require.NoError(t, db.Create(&models.Project{Name: "contract-gss-proj"}).Error)
	g := &models.Group{Name: "contract-gss-group"}
	require.NoError(t, db.Create(g).Error)
	secret := &models.SecretNode{Name: "contract-gss-secret", IsSecret: true, OwnerID: 1, ProjectID: 1}
	require.NoError(t, db.Create(secret).Error)
	require.NoError(t, db.Create(&models.ShareRecord{SecretID: secret.ID, OwnerID: 1, RecipientID: g.ID, IsGroup: true, Permission: "read"}).Error)

	h, err := NewShareHandler(cs)
	require.NoError(t, err)

	req := withUserCtx(withChiParamsPR2(
		httptest.NewRequest(http.MethodGet, "/api/v1/groups/1/shared-secrets", nil),
		"id", fmt.Sprintf("%d", g.ID),
	))
	w := httptest.NewRecorder()
	h.ListGroupSharedSecrets(w, req)

	contracttest.AssertOpenAPIResponse(t, req, w)
	require.Equal(t, http.StatusOK, w.Code)
}
