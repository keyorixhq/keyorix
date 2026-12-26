package handlers

// MACHTOKEN-DEFAULT-1 (ADR-030, amendment 2026-12-24): a machine token issued over
// HTTP without a lifetime expires after 90 days; a never-expiring token needs
// "never_expires": true, which cannot be combined with expires_in_days > 0.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIssueMachineToken_HTTP_LifetimeForms(t *testing.T) {
	for _, tc := range []struct {
		name     string
		body     map[string]any
		wantCode int
		wantDays int // 0 with wantCode 201 = never expires
	}{
		{"absent", map[string]any{}, http.StatusCreated, 90},
		{"zero", map[string]any{"expires_in_days": 0}, http.StatusCreated, 90},
		{"zero, never_expires false", map[string]any{"expires_in_days": 0, "never_expires": false}, http.StatusCreated, 90},
		{"explicit 30", map[string]any{"expires_in_days": 30}, http.StatusCreated, 30},
		{"never_expires", map[string]any{"never_expires": true}, http.StatusCreated, 0},
		{"never_expires with zero", map[string]any{"never_expires": true, "expires_in_days": 0}, http.StatusCreated, 0},
		{"never_expires with 30", map[string]any{"never_expires": true, "expires_in_days": 30}, http.StatusBadRequest, 0},
		{"negative", map[string]any{"expires_in_days": -1}, http.StatusBadRequest, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, projID := machineHandlerWithProjectS13(t)
			machine, err := h.coreService.Storage().CreateMachineIdentity(context.Background(), &models.MachineIdentity{
				ProjectID: projID, Name: "lifetime-machine", State: "active",
			})
			require.NoError(t, err)

			tc.body["name"] = "lifetime-token"
			raw, err := json.Marshal(tc.body)
			require.NoError(t, err)
			req := withUserCtx(withChiParams(
				httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(raw)),
				map[string]string{"id": machineUintToStr(projID), "machineId": machineUintToStr(machine.ID)},
			))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.IssueMachineToken(w, req)
			require.Equal(t, tc.wantCode, w.Code, "response body: %s", w.Body.String())

			creds, err := h.coreService.Storage().ListMachineIdentityCredentials(context.Background(), machine.ID)
			require.NoError(t, err)
			if tc.wantCode != http.StatusCreated {
				assert.Empty(t, creds, "a refused lifetime must not mint a token")
				return
			}
			require.Len(t, creds, 1)

			var resp struct {
				Data struct {
					ExpiresAt *time.Time `json:"expires_at"`
				} `json:"data"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			if tc.wantDays == 0 {
				assert.Nil(t, creds[0].ExpiresAt, "never_expires stores no expiry")
				assert.Nil(t, resp.Data.ExpiresAt, "the answer says never")
				return
			}
			require.NotNil(t, creds[0].ExpiresAt, "a token without never_expires must expire")
			assert.WithinDuration(t, time.Now().AddDate(0, 0, tc.wantDays), *creds[0].ExpiresAt, time.Hour)
			require.NotNil(t, resp.Data.ExpiresAt, "the answer carries the resulting expiry")
			assert.WithinDuration(t, *creds[0].ExpiresAt, *resp.Data.ExpiresAt, time.Second)
		})
	}
}
