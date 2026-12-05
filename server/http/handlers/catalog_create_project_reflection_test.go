package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

// validationPrefixedStorageError is a storage error whose text carries core's
// translated validation prefix ("Validation error: ..."): before HANDLER-ERRTEXT-MATCH-1
// the handlers that tested for that prefix reflected such a text verbatim as a 400.
func validationPrefixedStorageError(detail string) error {
	return errors.New(i18n.T("ErrorValidation", nil) + ": pq: constraint check " + detail)
}

// TestCreateProject_StorageErrorWithValidationPrefixIsNotReflected: only core's typed
// validation refusal (core.ErrValidation) is CreateProject's 400.
func TestCreateProject_StorageErrorWithValidationPrefixIsNotReflected(t *testing.T) {
	const detail = "driver-detail-6a1e"
	fw := newFoldWorld(t)
	h := NewCatalogHandler(fw.cs)
	fw.faulty.Arm(&faultstorage.FaultSpec{Method: "CreateProject", NthCall: 1, Kind: faultstorage.KindError, Err: validationPrefixedStorageError(detail)})
	defer fw.faulty.Arm(nil)
	w := httptest.NewRecorder()
	h.CreateProject(w, suReq(http.MethodPost, `{"name":"errtext-proj"}`, nil))
	require.True(t, fw.faulty.Fired(), "the storage fault must fire: %s", w.Body.String())
	assert.NotContains(t, w.Body.String(), detail, "the storage error's text reached the client")
	assert.NotEqual(t, http.StatusBadRequest, w.Code, "a storage failure is not a bad request")
}
