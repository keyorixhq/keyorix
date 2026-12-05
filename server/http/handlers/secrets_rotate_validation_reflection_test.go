package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// TestRotateSecret_StorageErrorWithValidationPrefixIsNotReflected
// (HANDLER-ERRTEXT-MATCH-1): only core's typed refusal (core.ErrSecretInvalidInput,
// or core.ErrValidation) is RotateSecret's 400; the secret read's storage error, which
// core wraps with %w, is not reflected even when it carries the translated
// "Validation error" prefix.
func TestRotateSecret_StorageErrorWithValidationPrefixIsNotReflected(t *testing.T) {
	const detail = "driver-detail-4c58"
	fw := newFoldWorld(t)
	h, err := NewSecretHandler(fw.cs)
	require.NoError(t, err)
	fw.faulty.Arm(&faultstorage.FaultSpec{Method: "GetSecret", NthCall: 1, Kind: faultstorage.KindError, Err: validationPrefixedStorageError(detail)})
	defer fw.faulty.Arm(nil)
	w := httptest.NewRecorder()
	h.RotateSecret(w, suReq(http.MethodPost, `{"new_value":"rotated"}`, map[string]string{"id": "5"}))
	require.True(t, fw.faulty.Fired(), "the storage fault must fire: %s", w.Body.String())
	assert.NotContains(t, w.Body.String(), detail, "the storage error's text reached the client")
	assert.NotEqual(t, http.StatusBadRequest, w.Code, "a storage failure is not a bad request")
}
