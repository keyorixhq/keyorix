package handlers

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// TestSetSecretSchedule_StorageErrorWithSafePhraseIsSanitized (HANDLER-ERRTEXT-MATCH-1):
// isSafeScheduleError matched validateScheduleParams' message prefixes with
// strings.Contains, so a storage error whose driver text merely contained one of them
// ("invalid day", "invalid timezone", ...) was sent to the client verbatim. Only a
// validation refusal (core.ErrValidation) may carry its own text.
func TestSetSecretSchedule_StorageErrorWithSafePhraseIsSanitized(t *testing.T) {
	const detail = "driver-detail-91c2"
	for _, phrase := range []string{"start_hour must be", "end_hour must be", "end_hour (", "invalid timezone", "invalid day"} {
		t.Run(phrase, func(t *testing.T) {
			_, db := freshCoreSchedule(t)
			sid := mkSchedHandlerSecret(t, db, "set-errtext-match")
			faulty := faultstorage.NewFaultyStorage(store.NewLocalStorage(db), &faultstorage.FaultSpec{
				Method: "SetSecretAccessSchedule", NthCall: 1, Kind: faultstorage.KindError,
				Err: errors.New(`pq: check constraint: ` + phrase + ` ` + detail),
			})
			h, err := NewSecretHandler(core.NewKeyorixCore(faulty))
			require.NoError(t, err)
			body := `{"allowed_days":"1,2,3,4,5","start_hour":9,"end_hour":17,"timezone":"UTC"}`
			req := withSchedUserCtx(withSchedChiParam(
				httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/v1/secrets/%d/schedule", sid), bytes.NewBufferString(body)),
				"id", fmt.Sprintf("%d", sid),
			))
			w := httptest.NewRecorder()
			h.SetSecretSchedule(w, req)
			require.True(t, faulty.Fired(), "the storage fault must fire")
			assert.NotContains(t, w.Body.String(), detail, "the storage error's text reached the client")
			assert.Contains(t, w.Body.String(), "an internal error occurred")
		})
	}
}

// TestSetSecretSchedule_ValidationMessageStillReflected: the caller still learns which
// field to fix.
func TestSetSecretSchedule_ValidationMessageStillReflected(t *testing.T) {
	cs, db := freshCoreSchedule(t)
	sid := mkSchedHandlerSecret(t, db, "set-errtext-validation")
	h, err := NewSecretHandler(cs)
	require.NoError(t, err)
	for body, want := range map[string]string{
		`{"allowed_days":"*","start_hour":-1,"end_hour":17}`:                     "start_hour must be in [0, 23], got -1",
		`{"allowed_days":"*","start_hour":9,"end_hour":25}`:                      "end_hour must be in [1, 24], got 25",
		`{"allowed_days":"*","start_hour":17,"end_hour":9}`:                      "end_hour (9) must be greater than start_hour (17)",
		`{"allowed_days":"*","start_hour":9,"end_hour":17,"timezone":"Nowhere"}`: `invalid timezone \"Nowhere\"`,
		`{"allowed_days":"8","start_hour":9,"end_hour":17}`:                      `invalid day \"8\"`,
	} {
		req := withSchedUserCtx(withSchedChiParam(
			httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/v1/secrets/%d/schedule", sid), bytes.NewBufferString(body)),
			"id", fmt.Sprintf("%d", sid),
		))
		w := httptest.NewRecorder()
		h.SetSecretSchedule(w, req)
		assert.Equal(t, http.StatusBadRequest, w.Code, body)
		assert.Contains(t, w.Body.String(), want, body)
	}
}
