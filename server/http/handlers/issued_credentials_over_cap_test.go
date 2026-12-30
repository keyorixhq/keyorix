package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/http/handlers/contracttest"
)

// Issue #6187: a principal with more live leases than the offboarding view can list gets a
// typed 422 with the sentinel's fixed text, not a 500 and not a short list that looks
// complete. The response is checked against the OpenAPI contract (the 422 is documented).
func TestListUserIssuedCredentials_OverTheCapIs422(t *testing.T) {
	h, db, projID := machineHandlerWithDB(t)

	issuer := uint(1) // the user withUserCtx authenticates as: an administrator
	now := time.Now().UTC()
	rows := make([]*models.DynamicSecretLease, 0, 10001)
	for i := range 10001 {
		rows = append(rows, &models.DynamicSecretLease{
			ConfigID: 1, ProjectID: projID, LeaseID: fmt.Sprintf("over-cap-%d", i), RoleName: "r", Status: "active",
			IssuedAt: now, ExpiresAt: now.Add(time.Hour), IssuedByUserID: &issuer,
		})
	}
	require.NoError(t, db.CreateInBatches(rows, 50).Error)

	req := withUserCtx(withChiParamsPR2(
		httptest.NewRequest(http.MethodGet, "/api/v1/users/1/issued-credentials", nil),
		"id", "1",
	))
	w := httptest.NewRecorder()
	h.ListUserIssuedCredentials(w, req)

	contracttest.AssertOpenAPIResponse(t, req, w)
	require.Equal(t, http.StatusUnprocessableEntity, w.Code)
	assert.Contains(t, w.Body.String(), "IssuedCredentialsOverCap")
	assert.Contains(t, w.Body.String(), "over the cap of 10000")
	assert.NotContains(t, w.Body.String(), "over-cap-", "the refusal lists no lease")
}
