// secret_schedule_outage_class_test.go — #5789: a storage fault in PUT
// /api/v1/secrets/{id}/schedule is the server's error (500, clientSafe text), never
// the 400 that tells the caller to fix a valid request. An invalid schedule keeps
// its 400 and its own text (positive control).
package handlers

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func putScheduleOutageClass(t *testing.T, h *SecretHandler, sid uint, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := withSchedUserCtx(withSchedChiParam(
		httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/v1/secrets/%d/schedule", sid), bytes.NewBufferString(body)),
		"id", fmt.Sprintf("%d", sid),
	))
	w := httptest.NewRecorder()
	h.SetSecretSchedule(w, req)
	return w
}

func TestSetSecretSchedule_StorageFaultIsServerError(t *testing.T) {
	t.Parallel()
	cs, db := freshCoreSchedule(t)
	sid := mkSchedHandlerSecret(t, db, "set-outage-class")
	h, err := NewSecretHandler(cs)
	require.NoError(t, err)

	// Control first, while storage is healthy: an invalid schedule is the caller's 400.
	w := putScheduleOutageClass(t, h, sid, `{"allowed_days":"1,2","start_hour":17,"end_hour":9,"timezone":"UTC"}`)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "end_hour (9) must be greater than start_hour (17)")

	dropScheduleTable(t, db)
	w = putScheduleOutageClass(t, h, sid, `{"allowed_days":"1,2,3,4,5","start_hour":9,"end_hour":17,"timezone":"UTC"}`)
	assert.Equal(t, http.StatusInternalServerError, w.Code, "a storage fault must not be answered as the caller's 400")
	for _, leak := range []string{"secret_access_schedules", "no such table", "SELECT", "INSERT"} {
		assert.NotContains(t, w.Body.String(), leak)
	}
}
