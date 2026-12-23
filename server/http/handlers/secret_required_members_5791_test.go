package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSetSecretSchedule_RequiredMembersRefused_5791: the spec requires allowed_days,
// start_hour and end_hour and declares them non-nullable. An absent or null member is
// a 400 that names the field, answered before any storage call (the schedule table is
// dropped, so a request that reached storage would answer 500), and no schedule is
// stored. An explicit start_hour of 0 stays valid.
func TestSetSecretSchedule_RequiredMembersRefused_5791(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		body  string
		field string
	}{
		{"start_hour absent", `{"allowed_days":"1,2,3","end_hour":17,"timezone":"UTC"}`, "start_hour"},
		{"start_hour null", `{"allowed_days":"1,2,3","start_hour":null,"end_hour":17,"timezone":"UTC"}`, "start_hour"},
		{"end_hour absent", `{"allowed_days":"1,2,3","start_hour":9,"timezone":"UTC"}`, "end_hour"},
		{"end_hour null", `{"allowed_days":"1,2,3","start_hour":9,"end_hour":null,"timezone":"UTC"}`, "end_hour"},
		{"allowed_days absent", `{"start_hour":9,"end_hour":17,"timezone":"UTC"}`, "allowed_days"},
		{"allowed_days null", `{"allowed_days":null,"start_hour":9,"end_hour":17,"timezone":"UTC"}`, "allowed_days"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cs, db := freshCoreSchedule(t)
			sid := mkSchedHandlerSecret(t, db, "required-"+tc.field)
			dropScheduleTable(t, db)
			h, err := NewSecretHandler(cs)
			require.NoError(t, err)
			req := withSchedUserCtx(withSchedChiParam(
				httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/v1/secrets/%d/schedule", sid), bytes.NewBufferString(tc.body)),
				"id", fmt.Sprintf("%d", sid),
			))
			w := httptest.NewRecorder()
			h.SetSecretSchedule(w, req)
			require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), tc.field)
		})
	}
}

// TestSetSecretSchedule_ExplicitZeroStartHourValid_5791: an explicit start_hour of 0
// is a real value (the window opens at midnight on purpose) and is stored as sent.
func TestSetSecretSchedule_ExplicitZeroStartHourValid_5791(t *testing.T) {
	t.Parallel()
	cs, db := freshCoreSchedule(t)
	sid := mkSchedHandlerSecret(t, db, "explicit-zero-start")
	h, err := NewSecretHandler(cs)
	require.NoError(t, err)
	body := `{"allowed_days":"1,2,3,4,5","start_hour":0,"end_hour":17,"timezone":"UTC"}`
	req := withSchedUserCtx(withSchedChiParam(
		httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/v1/secrets/%d/schedule", sid), bytes.NewBufferString(body)),
		"id", fmt.Sprintf("%d", sid),
	))
	w := httptest.NewRecorder()
	h.SetSecretSchedule(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `"start_hour":0`)
}

func putTagsBody5791(t *testing.T, h *SecretHandler, id uint, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := withUserCtxS14(withChiParamS14(
		httptest.NewRequest(http.MethodPut, "/api/v1/secrets/1/tags", bytes.NewBufferString(body)),
		"id", strconv.Itoa(int(id)),
	))
	w := httptest.NewRecorder()
	h.SetTags(w, req)
	return w
}

func readTags5791(t *testing.T, h *SecretHandler, id uint) []string {
	t.Helper()
	req := withUserCtxS14(withChiParamS14(
		httptest.NewRequest(http.MethodGet, "/api/v1/secrets/1/tags", nil),
		"id", strconv.Itoa(int(id)),
	))
	w := httptest.NewRecorder()
	h.GetTags(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp struct {
		Data struct {
			Tags []string `json:"tags"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	return resp.Data.Tags
}

// TestSetTags_AbsentOrNullRefusedExistingTagsKept_5791: an absent or null tags member
// is a 400 and the stored tags are untouched; an explicit [] still clears them.
func TestSetTags_AbsentOrNullRefusedExistingTagsKept_5791(t *testing.T) {
	for _, body := range []string{`{}`, `{"tags":null}`} {
		t.Run(body, func(t *testing.T) {
			h, id := freshSecretHandlerS14(t)
			require.Equal(t, http.StatusOK, putTagsBody5791(t, h, id, `{"tags":["prod","web"]}`).Code)

			w := putTagsBody5791(t, h, id, body)
			require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), "tags")
			assert.Equal(t, []string{"prod", "web"}, readTags5791(t, h, id))
		})
	}

	t.Run("explicit empty list clears", func(t *testing.T) {
		h, id := freshSecretHandlerS14(t)
		require.Equal(t, http.StatusOK, putTagsBody5791(t, h, id, `{"tags":["prod"]}`).Code)
		w := putTagsBody5791(t, h, id, `{"tags":[]}`)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Empty(t, readTags5791(t, h, id))
	})
}
