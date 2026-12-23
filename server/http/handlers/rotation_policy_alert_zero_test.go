package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// COMMUNITY-FIXES-3 item 5: an explicit alert_days_before of 0 is stored as 0; omitting the
// field keeps the documented default of 7 (capped below a short interval).
func TestRotationPolicyCreate_AlertDaysBeforeZeroIsZeroOmittedIsDefault(t *testing.T) {
	cases := []struct {
		name string
		body string
		want int
	}{
		{"explicit zero", `{"name":"a","scope":"project","project_id":1,"interval_days":30,"alert_days_before":0}`, 0},
		{"explicit value", `{"name":"b","scope":"project","project_id":1,"interval_days":30,"alert_days_before":5}`, 5},
		{"omitted, long interval", `{"name":"c","scope":"project","project_id":1,"interval_days":30}`, 7},
		{"omitted, short interval", `{"name":"d","scope":"project","project_id":1,"interval_days":3}`, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handler, _ := setupRotationPolicyTest(t)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/rotation-policies", bytes.NewBufferString(tc.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			handler.Create(w, withUserCtx(req))
			require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

			var resp struct {
				Data models.RotationPolicy `json:"data"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			assert.Equal(t, tc.want, resp.Data.AlertDaysBefore)
		})
	}
}
