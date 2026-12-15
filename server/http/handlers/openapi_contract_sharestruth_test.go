package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/http/handlers/contracttest"
	"github.com/stretchr/testify/require"
)

// TestContractSharesTruth_ListShares validates GET /api/v1/shares against its
// response schema (the same ShareViewPage as GET /api/v1/shares/owned), which
// forbids any field beyond the ShareView set. Both a share the caller owns and
// the filter query parameters are exercised.
func TestContractSharesTruth_ListShares(t *testing.T) {
	cs, db := freshCoreS12WithAdmin(t)
	require.NoError(t, db.Create(&models.Project{Name: "contract-sharestruth-proj"}).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: 1, RoleID: 1, ProjectID: 1}).Error)
	secret := &models.SecretNode{Name: "contract-sharestruth-secret", IsSecret: true, OwnerID: 1, ProjectID: 1}
	require.NoError(t, db.Create(secret).Error)
	require.NoError(t, db.Create(&models.ShareRecord{SecretID: secret.ID, OwnerID: 1, RecipientID: 2, Permission: "read"}).Error)

	h, err := NewShareHandler(cs)
	require.NoError(t, err)

	target := fmt.Sprintf("/api/v1/shares?secretId=%d&recipientType=user&page=1&pageSize=5", secret.ID)
	req := withUserCtx(httptest.NewRequest(http.MethodGet, target, nil))
	w := httptest.NewRecorder()
	h.ListShares(w, req)

	contracttest.AssertOpenAPIResponse(t, req, w)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), fmt.Sprintf(`"secretId":%d`, secret.ID))
}
