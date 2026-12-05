package handlers

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// TestSCIMCreateUser_StorageErrorNamingTheAllowlistIsNotReflected
// (HANDLER-ERRTEXT-MATCH-1): CreateUser passed the error text to the IdP as a 403
// whenever it contained "not on the allowlist". core wraps the dedup lookup's storage
// error ("failed to check for an existing user: %w"), so a driver text containing the
// phrase was reflected, and the IdP stopped retrying a transient failure. Only core's
// whole domain-refusal message is a 403.
func TestSCIMCreateUser_StorageErrorNamingTheAllowlistIsNotReflected(t *testing.T) {
	h, fs, _ := setupSCIMFaultTest(t)
	fs.Arm(&faultstorage.FaultSpec{Method: "GetUserByEmail", NthCall: 1, Kind: faultstorage.KindError,
		Err: errors.New("pq: value not on the allowlist for column email " + scimInjectedDetail)})
	w := httptest.NewRecorder()
	h.CreateUser(w, httptest.NewRequest(http.MethodPost, "/scim/v2/Users",
		bytes.NewBufferString(`{"userName":"scim-errtext@example.com"}`)))
	require.True(t, fs.Fired(), "the storage fault must fire")
	assert.NotContains(t, w.Body.String(), scimInjectedDetail, "the storage error's text reached the IdP")
	assert.NotEqual(t, http.StatusForbidden, w.Code, "a storage failure is not a domain refusal")
}
