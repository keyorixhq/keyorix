// openapi_contract_remove_secret_dependency_test.go — pins the success status of
// DELETE /api/v1/secrets/{id}/dependencies/{depId} (removeSecretDependency).
//
// The handler has always answered 200 with an envelope, while openapi.yaml declared 204
// (REVIEW-5519-DEEP-2). The shipped wire contract is the handler's, so the spec was aligned to it.
// This test fails if either side moves without the other.
package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/http/handlers/contracttest"
)

func TestContractRemoveSecretDependency_SuccessStatusMatchesSpec(t *testing.T) {
	cs, db := freshDepCovCore(t)
	h, err := NewSecretHandler(cs)
	require.NoError(t, err)

	projID, envID := seedProjectEnv(t, db)
	dependentID := mkDepSecret(t, db, projID, envID, "contract-rem-dependent")
	upstreamID := mkDepSecret(t, db, projID, envID, "contract-rem-upstream")
	edge := &models.SecretDependency{
		ProjectID:         projID,
		DependentSecretID: dependentID,
		DependsOnSecretID: upstreamID,
	}
	require.NoError(t, db.Create(edge).Error)

	path := fmt.Sprintf("/api/v1/secrets/%d/dependencies/%d", dependentID, edge.ID)
	req := withUserCtx(withChiParams(
		httptest.NewRequest(http.MethodDelete, path, nil),
		map[string]string{"id": fmt.Sprintf("%d", dependentID), "depId": fmt.Sprintf("%d", edge.ID)},
	))
	w := httptest.NewRecorder()
	h.RemoveSecretDependency(w, req)

	contracttest.AssertOpenAPIResponse(t, req, w)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `"removed":true`)

	declared := declaredStatuses(t, http.MethodDelete, "/api/v1/secrets/{id}/dependencies/{depId}")
	assert.True(t, declared["200"], "handler answers 200 but the spec declares only %v", sortedKeys(declared))
	assert.False(t, declared["204"], "the handler never answers 204; a client waiting for it would misread the 200")
}
