package faultops

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// Project invitation resend (FAULTOPS-COVERAGE-1, #5335): POST
// /api/v1/projects/{id}/invitations/{invitationId}/resend reissues the accept link of a
// pending invitation through the same deliverSetupLink path as the create route, so the
// same #4963 display-record row applies (see
// oracle_a_by_design_entry_display_record_invitation_test.go).
//
// The create route issues a setup token, and a resend inside resendMinInterval of it is
// throttled (429), which would make the unfaulted run fail. Setup therefore ages every
// setup token past the interval. Setup runs unfaulted.
const restResendInvitationKey = "REST POST /api/v1/projects/{id}/invitations/{invitationId}/resend"

func resendInvitationSetup(ctx context.Context, w *faultWorld) (any, error) {
	st, body, err := httpJSON(ctx, w, http.MethodPost, "/api/v1/projects/1/invitations", map[string]any{
		"email": "fuzz-resend@example.com", "role": "project_viewer",
	})
	if err != nil {
		return nil, err
	}
	if st/100 != 2 {
		return nil, fmt.Errorf("setup CreateInvitation: HTTP %d: %s", st, body)
	}
	var decoded struct {
		Data struct {
			Invitation struct {
				ID uint `json:"id"`
			} `json:"invitation"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil || decoded.Data.Invitation.ID == 0 {
		return nil, fmt.Errorf("decoding CreateInvitation response: %w (body=%s)", err, body)
	}
	aged := time.Now().UTC().Add(-time.Hour)
	var tokens []models.SetupToken
	if err := w.db.WithContext(ctx).Find(&tokens).Error; err != nil {
		return nil, fmt.Errorf("setup: listing setup tokens to age: %w", err)
	}
	for i := range tokens {
		tokens[i].CreatedAt = aged
		// Save, not Update: the write goes through the model's BeforeSave hook.
		if err := w.db.WithContext(ctx).Save(&tokens[i]).Error; err != nil {
			return nil, fmt.Errorf("setup: ageing a setup token past the resend throttle: %w", err)
		}
	}
	return decoded.Data.Invitation.ID, nil
}

func restResendInvitationExec(ctx context.Context, w *faultWorld, state any) (opResult, error) {
	st, body, err := httpJSON(ctx, w, http.MethodPost, fmt.Sprintf("/api/v1/projects/1/invitations/%d/resend", state.(uint)), nil)
	if err != nil {
		return opResult{}, err
	}
	return httpResult(st, body), nil
}

func init() {
	registerOps("invitation_resend",
		operation{Key: restResendInvitationKey, Setup: resendInvitationSetup, Execute: restResendInvitationExec},
	)
	registerOverrides("invitation_resend", map[string]overrideEntry{
		restResendInvitationKey: {StatusFuzzed, "opCatalog[invitation_resend] — ops_invitation_resend_test.go"},
	})
}
