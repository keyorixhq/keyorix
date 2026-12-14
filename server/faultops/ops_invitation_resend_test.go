package faultops

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// FAULTOPS-COVERAGE-2 family 3 (#5335): POST /api/v1/projects/{id}/invitations/{invitationId}/resend
// re-issues the invitation's setup link through provisionSetupLinkThrottled, the #4963
// out-of-band credential display record path shared with the invitation create routes.
const restInvitationResendKey = "REST POST /api/v1/projects/{id}/invitations/{invitationId}/resend"

func invitationResendSetup(ctx context.Context, w *faultWorld) (any, error) {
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
	// Creating the invitation already issued a setup link, and a resend inside the
	// throttle interval is refused (429), which would leave the op with nothing to fault.
	// Age that token past the interval so the resend under test is the one that issues.
	// Saved through the model (not a raw column Update) so its BeforeSave hook normalises the time.
	var tokens []models.SetupToken
	if err := w.db.Find(&tokens).Error; err != nil {
		return nil, fmt.Errorf("setup: list the invitation's setup tokens: %w", err)
	}
	for i := range tokens {
		tokens[i].CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
		if err := w.db.Save(&tokens[i]).Error; err != nil {
			return nil, fmt.Errorf("setup: age the invitation's setup token: %w", err)
		}
	}
	return decoded.Data.Invitation.ID, nil
}

func invitationResendExec(ctx context.Context, w *faultWorld, state any) (opResult, error) {
	st, body, err := httpJSON(ctx, w, http.MethodPost, fmt.Sprintf("/api/v1/projects/1/invitations/%d/resend", state.(uint)), nil)
	if err != nil {
		return opResult{}, err
	}
	return httpResult(st, body), nil
}

func init() {
	registerOps("invitation_resend", operation{Key: restInvitationResendKey, Setup: invitationResendSetup, Execute: invitationResendExec})
	registerOverrides("invitation_resend", map[string]overrideEntry{
		restInvitationResendKey: {StatusFuzzed, "opCatalog[invitation_resend] — ops_invitation_resend_test.go, swept by TestFaultopsCoverage2Sweep"},
	})
	faultopsCoverage2SweepOps = append(faultopsCoverage2SweepOps, restInvitationResendKey)
}
