package faultops

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	coreStorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// FAULTOPS-COVERAGE-2 family 3 (#5335): POST /api/v1/projects/{id}/break-glass/{activationId}/review.
// ReviewBreakGlass writes the review columns and its break_glass.reviewed audit row in one
// withAuditedMutation transaction, fail closed (#4718): a review with no record of who signed
// it off must not stand. Setup seeds a CONCLUDED activation (revoked) of another user, since a
// still-active activation and a self-review are both refused before any write.
const restBreakGlassReviewKey = "REST POST /api/v1/projects/{id}/break-glass/{activationId}/review"

func breakGlassReviewSetup(ctx context.Context, w *faultWorld) (any, error) {
	st, body, err := httpJSON(ctx, w, http.MethodPost, "/api/v1/projects", map[string]any{"name": "fuzz-bg-review-project"})
	if err != nil {
		return nil, err
	}
	if st/100 != 2 {
		return nil, fmt.Errorf("setup CreateProject: HTTP %d: %s", st, body)
	}
	var proj struct {
		Data struct {
			ID uint `json:"ID"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &proj); err != nil || proj.Data.ID == 0 {
		return nil, fmt.Errorf("decoding CreateProject response: %w (body=%s)", err, body)
	}
	userID, err := createUserForFuzz(ctx, w, "fuzz-bg-review-user")
	if err != nil {
		return nil, err
	}
	roleID, err := createRoleForFuzz(ctx, w)
	if err != nil {
		return nil, err
	}
	if err := w.faulty.AssignRole(ctx, userID, roleID, coreStorage.Scope{ProjectID: proj.Data.ID}); err != nil {
		return nil, fmt.Errorf("setup AssignRole: %w", err)
	}
	revokedAt := time.Now().Add(-time.Minute)
	activation, err := w.faulty.CreateBreakGlassActivation(ctx, &models.BreakGlassActivation{
		ProjectID:     proj.Data.ID,
		UserID:        userID,
		RoleID:        roleID,
		RoleName:      "fuzz-role",
		Justification: "fuzz break-glass review",
		State:         "revoked",
		RevokedBy:     userID,
		RevokedAt:     &revokedAt,
	})
	if err != nil {
		return nil, fmt.Errorf("setup CreateBreakGlassActivation: %w", err)
	}
	return map[string]uint{"projectID": proj.Data.ID, "activationID": activation.ID}, nil
}

func breakGlassReviewExec(ctx context.Context, w *faultWorld, state any) (opResult, error) {
	s := state.(map[string]uint)
	st, body, err := httpJSON(ctx, w, http.MethodPost,
		fmt.Sprintf("/api/v1/projects/%d/break-glass/%d/review", s["projectID"], s["activationID"]),
		map[string]any{"note": "reviewed by the fault harness: the emergency access was used as justified"})
	if err != nil {
		return opResult{}, err
	}
	return httpResult(st, body), nil
}

func init() {
	registerOps("break_glass_review", operation{Key: restBreakGlassReviewKey, Setup: breakGlassReviewSetup, Execute: breakGlassReviewExec})
	registerOverrides("break_glass_review", map[string]overrideEntry{
		restBreakGlassReviewKey: {StatusFuzzed, "opCatalog[break_glass_review] — ops_break_glass_review_test.go, swept by TestFaultopsCoverage2Sweep"},
	})
	auditTx3FailClosedOps = append(auditTx3FailClosedOps, restBreakGlassReviewKey)
	faultopsCoverage2SweepOps = append(faultopsCoverage2SweepOps, restBreakGlassReviewKey)
}
