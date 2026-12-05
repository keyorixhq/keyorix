package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// TestApplyTemplate_StorageErrorNamingClassificationIsNotReflected
// (HANDLER-ERRTEXT-MATCH-1): ApplyTemplate sent the error text as a 400 whenever it
// contained "invalid classification", so the template read's storage error (wrapped
// by core with %w) carrying those words was reflected verbatim. Only core's typed
// refusal (core.ErrSecretInvalidInput) is the 400.
func TestApplyTemplate_StorageErrorNamingClassificationIsNotReflected(t *testing.T) {
	const detail = "driver-detail-3d72"
	fw := newFoldWorld(t)
	h := NewSecretTemplateHandler(fw.cs)
	fw.faulty.Arm(&faultstorage.FaultSpec{Method: "GetSecretTemplate", NthCall: 1, Kind: faultstorage.KindError,
		Err: errors.New("pq: invalid classification enum value " + detail)})
	defer fw.faulty.Arm(nil)
	w := httptest.NewRecorder()
	h.Apply(w, suReq(http.MethodPost, `{"classification":"internal"}`, map[string]string{"id": "3"}))
	require.True(t, fw.faulty.Fired(), "the storage fault must fire: %s", w.Body.String())
	assert.NotContains(t, w.Body.String(), detail, "the storage error's text reached the client")
	assert.NotEqual(t, http.StatusBadRequest, w.Code, "a storage failure is not a bad request")
}

// TestApplyTemplate_InvalidClassificationStillReflected: the caller still learns the
// allowed labels.
func TestApplyTemplate_InvalidClassificationStillReflected(t *testing.T) {
	fw := newFoldWorld(t)
	h := NewSecretTemplateHandler(fw.cs)
	w := httptest.NewRecorder()
	h.Apply(w, suReq(http.MethodPost, `{"classification":"bogus"}`, map[string]string{"id": "3"}))
	assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `invalid classification \"bogus\"`)
}
