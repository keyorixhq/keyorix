// project_mfa_outage_class_test.go — #5787: a GetProject storage fault behind the
// per-project MFA gate is an outage (503 storage_unavailable), never the 403
// ProjectMFARequired verdict ("enrol a second factor"). The request stays refused;
// only the class of the answer changes. A project that really requires MFA and an
// ordinary permission refusal answer exactly as before (positive controls).
package middleware

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// errProjectReadOutage is a driver-shaped failure whose text carries what the
// answer must never repeat: a host, a DSN and SQL.
var errProjectReadOutage = errors.New(`failed to get project: dial tcp 10.9.8.7:5432: connection reset by peer (postgres://kx:s3cret@db/kx) SELECT * FROM "projects" WHERE id = 1`)

const projectMFARequiredText = "This project requires multi-factor authentication. Sign in with a second factor (enrol one first if you have none) to access it."

func serveProjectMFAOutage(cs *core.KeyorixCore, projectID uint, allowed bool) (*httptest.ResponseRecorder, bool) {
	sessionNoMFA := &UserContext{UserID: 1, ActorType: core.ActorTypeUser, SessionAuth: true, MFAEnabled: false}
	reached := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	})
	w := httptest.NewRecorder()
	finishScopedPermissionRequest(next, w, reqWithUser(sessionNoMFA), cs, core.Scope{ProjectID: projectID}, allowed, nil, "Insufficient permissions")
	return w, reached
}

func TestProjectMFAGate_StorageFaultIsOutageNotMFARequired(t *testing.T) {
	fs := faultstorage.NewFaultyStorage(newPMSStorage(t), &faultstorage.FaultSpec{
		Method: "GetProject", NthCall: 1, Kind: faultstorage.KindError, Err: errProjectReadOutage,
	})
	w, reached := serveProjectMFAOutage(core.NewKeyorixCore(fs), 1, true)
	require.True(t, fs.Fired(), "precondition: the MFA lookup must hit the injected fault")
	assert.False(t, reached, "access stays refused when the project's MFA policy cannot be read")
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.NotEmpty(t, w.Header().Get("Retry-After"))
	body := w.Body.String()
	assert.Contains(t, body, "storage_unavailable")
	assert.Contains(t, body, core.StorageReadUnavailableMessage)
	for _, leak := range []string{"ProjectMFARequired", "multi-factor", "10.9.8.7", "postgres://", "s3cret", "SELECT", "projects"} {
		assert.NotContains(t, body, leak)
	}
}

// TestProjectMFAGate_PolicyVerdictsUnchanged: the controls keep today's answers,
// text included.
func TestProjectMFAGate_PolicyVerdictsUnchanged(t *testing.T) {
	cs := core.NewKeyorixCore(newPMSStorage(t))

	w, reached := serveProjectMFAOutage(cs, 1, true)
	assert.False(t, reached)
	assert.Equal(t, http.StatusForbidden, w.Code, "a project that really requires MFA still answers 403")
	assert.Contains(t, w.Body.String(), "ProjectMFARequired")
	assert.Contains(t, w.Body.String(), projectMFARequiredText)

	w, reached = serveProjectMFAOutage(cs, 1, false)
	assert.False(t, reached)
	assert.Equal(t, http.StatusForbidden, w.Code, "an ordinary permission refusal still answers 403")
	assert.Contains(t, w.Body.String(), "Insufficient permissions")
	assert.NotContains(t, w.Body.String(), "storage_unavailable")
}
