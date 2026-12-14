// secrets_list_storage_unavailable_test.go — FOLDER-LIST-TAILS-1: a typed storage read
// fault from the list (a folder-grant expansion that could not read its tree) answers
// 503 storage_unavailable with Retry-After and the fixed text, never 500 InternalError
// and never the driver error; any other list error stays a 500.
package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
)

func TestSendListSecretsError_StorageReadFaultIs503(t *testing.T) {
	h, _ := freshListFixtureS38(t)
	driverErr := errors.New("driver: bad connection")

	r := httptest.NewRequest(http.MethodGet, "/api/v1/secrets", nil)
	w := httptest.NewRecorder()
	h.sendListSecretsError(w, r, core.ReadFault(driverErr))
	require.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), storageUnavailableCode)
	assert.Equal(t, "5", w.Header().Get("Retry-After"))
	assert.NotContains(t, w.Body.String(), driverErr.Error())

	other := httptest.NewRecorder()
	h.sendListSecretsError(other, r, driverErr)
	assert.Equal(t, http.StatusInternalServerError, other.Code, "an untyped list error is still a 500")
}
