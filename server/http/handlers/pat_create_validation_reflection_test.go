package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// TestCreatePAT_StorageErrorWithValidationPrefixIsNotReflected
// (HANDLER-ERRTEXT-MATCH-1): only core's typed validation refusal (core.ErrValidation)
// is CreatePAT's 400.
func TestCreatePAT_StorageErrorWithValidationPrefixIsNotReflected(t *testing.T) {
	const detail = "driver-detail-27fd"
	fw := newFoldWorld(t)
	h := NewPATHandler(fw.cs)
	fw.faulty.Arm(&faultstorage.FaultSpec{Method: "CreatePersonalAccessToken", NthCall: 1, Kind: faultstorage.KindError, Err: validationPrefixedStorageError(detail)})
	defer fw.faulty.Arm(nil)
	w := httptest.NewRecorder()
	h.CreatePAT(w, suReq(http.MethodPost, `{"name":"errtext-pat"}`, nil))
	require.True(t, fw.faulty.Fired(), "the storage fault must fire: %s", w.Body.String())
	assert.NotContains(t, w.Body.String(), detail, "the storage error's text reached the client")
	assert.NotEqual(t, http.StatusBadRequest, w.Code, "a storage failure is not a bad request")
}
