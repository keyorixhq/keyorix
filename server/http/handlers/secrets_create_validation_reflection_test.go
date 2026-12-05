package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestCreateSecret_StorageErrorWithValidationPrefixIsNotReflected
// (HANDLER-ERRTEXT-MATCH-1): only core's typed refusal (core.ErrSecretInvalidInput)
// is CreateSecret's 400; a storage error carrying the translated "Validation error"
// prefix is not reflected.
func TestCreateSecret_StorageErrorWithValidationPrefixIsNotReflected(t *testing.T) {
	const detail = "driver-detail-91aa"
	fw := newFoldWorld(t)
	p := &models.Project{Name: "errtext-secret-proj"}
	require.NoError(t, fw.db.Create(p).Error)
	e := &models.Environment{ProjectID: p.ID, Name: "errtext-env"}
	require.NoError(t, fw.db.Create(e).Error)
	h, err := NewSecretHandler(fw.cs)
	require.NoError(t, err)
	fw.faulty.Arm(&faultstorage.FaultSpec{Method: "CreateSecret", NthCall: 1, Kind: faultstorage.KindError, Err: validationPrefixedStorageError(detail)})
	defer fw.faulty.Arm(nil)
	body := fmt.Sprintf(`{"name":"errtext-secret","value":"v","project_id":%d,"environment_id":%d,"type":"generic"}`, p.ID, e.ID)
	w := httptest.NewRecorder()
	h.CreateSecret(w, suReq(http.MethodPost, body, nil))
	require.True(t, fw.faulty.Fired(), "the storage fault must fire: %s", w.Body.String())
	assert.NotContains(t, w.Body.String(), detail, "the storage error's text reached the client")
	assert.NotEqual(t, http.StatusBadRequest, w.Code, "a storage failure is not a bad request")
}
