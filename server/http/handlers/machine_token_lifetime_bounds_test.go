package handlers

// IDENTITY-INPUT-BOUNDS-1 item 2: expires_in_days <= 0 used to mint a non-expiring
// token with no error, and a huge value overflowed time.AddDate. A negative value or
// one above core.MaxMachineTokenLifetimeDays is 400. MACHTOKEN-DEFAULT-1 (ADR-030
// amendment 2026-12-24): 0 is the 90-day default (never_expires:
// machine_token_default_lifetime_test.go).

import (
	"bytes"
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestIssueMachineToken_ExpiresInDaysBounds(t *testing.T) {
	for _, tc := range []struct {
		days       int64
		wantStatus int
		wantDays   int // the expiry a 201 must carry, in days from now
	}{
		{-1, http.StatusBadRequest, 0},
		{0, http.StatusCreated, 90},
		{36500, http.StatusCreated, 36500},
		{36501, http.StatusBadRequest, 0},
		{math.MaxInt32, http.StatusBadRequest, 0},
		{math.MinInt32, http.StatusBadRequest, 0},
	} {
		t.Run(strconv.FormatInt(tc.days, 10), func(t *testing.T) {
			h, projID := machineHandlerWithProjectS13(t)
			machine, err := h.coreService.Storage().CreateMachineIdentity(context.Background(), &models.MachineIdentity{
				ProjectID: projID, Name: "lifetime-bounds", State: "active",
			})
			require.NoError(t, err)

			body := []byte(`{"name":"lt","expires_in_days":` + strconv.FormatInt(tc.days, 10) + `}`)
			req := withUserCtx(withChiParams(
				httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)),
				map[string]string{"id": machineUintToStr(projID), "machineId": machineUintToStr(machine.ID)},
			))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.IssueMachineToken(w, req)
			require.Equal(t, tc.wantStatus, w.Code, w.Body.String())

			// Effect, read from storage: a refused request mints nothing; an accepted
			// one stores the expiry the request asked for (the 90-day default for 0).
			creds, err := h.coreService.Storage().ListMachineIdentityCredentials(context.Background(), machine.ID)
			require.NoError(t, err)
			if tc.wantStatus != http.StatusCreated {
				assert.Empty(t, creds, "a refused lifetime must not mint a token")
				return
			}
			require.Len(t, creds, 1)
			require.NotNil(t, creds[0].ExpiresAt, "0 = the 90-day default, not never")
			want := time.Now().AddDate(0, 0, tc.wantDays)
			assert.WithinDuration(t, want, *creds[0].ExpiresAt, time.Hour)
		})
	}
}
