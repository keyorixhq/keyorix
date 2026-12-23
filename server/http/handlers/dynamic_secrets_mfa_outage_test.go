// dynamic_secrets_mfa_outage_test.go — #5787: denyAuthz answers a project MFA
// policy that could not be read (mfaBlocked with the fault in lookupErr) as an
// outage, 503 storage_unavailable, not the 403 ProjectMFARequired verdict; with no
// fault the verdict is unchanged (positive control).
package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keyorixhq/keyorix/internal/core"
)

func TestDenyAuthz_ProjectMFAPolicyFaultIsOutage(t *testing.T) {
	h := newDynamicSecretHandlerS7(t)
	w := httptest.NewRecorder()
	fault := core.ReadFault(errors.New(`dial tcp 10.9.8.7:5432: connection reset by peer SELECT * FROM "projects"`))
	h.denyAuthz(w, httptest.NewRequest(http.MethodGet, "/", nil), true, fault)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.Contains(t, w.Body.String(), "storage_unavailable")
	for _, leak := range []string{"ProjectMFARequired", "10.9.8.7", "SELECT", "projects"} {
		assert.NotContains(t, w.Body.String(), leak)
	}

	w = httptest.NewRecorder()
	h.denyAuthz(w, httptest.NewRequest(http.MethodGet, "/", nil), true, nil)
	assert.Equal(t, http.StatusForbidden, w.Code, "control: a project that really requires MFA")
	assert.Contains(t, w.Body.String(), "ProjectMFARequired")
}
