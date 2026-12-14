package faultops

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/keyorixhq/keyorix/internal/core"
	coreStorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// Self-share removal and break-glass review (FAULTOPS-COVERAGE-1, #5335).
//
//   - DELETE /api/v1/secrets/{id}/self-share (core.RemoveSelfFromShare) deletes the
//     caller's own share. A removal narrows access, so it is never blocked by the audit
//     log: the share_self_removed row is written, or queued, exactly once (AUDIT-TX-3).
//   - POST /api/v1/projects/{id}/break-glass/{activationId}/review (core.ReviewBreakGlass)
//     records the review and its break_glass.reviewed row in ONE transaction, fail
//     closed (#4718): a review with no record of who signed it off must not stand.
//
// Setup runs unfaulted and seeds the rows straight into storage: a share to the acting
// admin owned by another user, and a revoked activation of another user (a review of
// one's own activation, or of a still-active one, is refused).
const (
	restSelfShareDeleteKey     = "REST DELETE /api/v1/secrets/{id}/self-share"
	restBreakGlassReviewKey    = "REST POST /api/v1/projects/{id}/break-glass/{activationId}/review"
	selfShareRemovedAuditEvent = "share_self_removed"
)

func selfShareSetup(ctx context.Context, w *faultWorld) (any, error) {
	secretID, err := createSecretForFuzz(ctx, w)
	if err != nil {
		return nil, err
	}
	owner, err := createUserForFuzz(ctx, w, "fuzz-selfshare-owner")
	if err != nil {
		return nil, err
	}
	admin, err := w.faulty.GetUserByUsername(ctx, "faultadmin")
	if err != nil {
		return nil, fmt.Errorf("setup: looking up the acting admin: %w", err)
	}
	share := models.ShareRecord{SecretID: secretID, OwnerID: owner, RecipientID: admin.ID, Permission: "read"}
	if err := w.db.WithContext(ctx).Create(&share).Error; err != nil {
		return nil, fmt.Errorf("setup: inserting the share: %w", err)
	}
	return secretID, nil
}

func restSelfShareDeleteExec(ctx context.Context, w *faultWorld, state any) (opResult, error) {
	st, body, err := httpJSON(ctx, w, http.MethodDelete, fmt.Sprintf("/api/v1/secrets/%d/self-share", state.(uint)), nil)
	if err != nil {
		return opResult{}, err
	}
	return httpResult(st, body), nil
}

func breakGlassReviewSetup(ctx context.Context, w *faultWorld) (any, error) {
	pStatus, pBody, err := httpJSON(ctx, w, http.MethodPost, "/api/v1/projects", map[string]any{"name": "fuzz-bgreview-project"})
	if err != nil {
		return nil, err
	}
	if pStatus/100 != 2 {
		return nil, fmt.Errorf("setup CreateProject: HTTP %d: %s", pStatus, pBody)
	}
	var proj struct {
		Data struct {
			ID uint `json:"ID"`
		} `json:"data"`
	}
	if err := json.Unmarshal(pBody, &proj); err != nil || proj.Data.ID == 0 {
		return nil, fmt.Errorf("decoding CreateProject response: %w (body=%s)", err, pBody)
	}
	userID, err := createUserForFuzz(ctx, w, "fuzz-bgreview-user")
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
	activation, err := w.faulty.CreateBreakGlassActivation(ctx, &models.BreakGlassActivation{
		ProjectID:     proj.Data.ID,
		UserID:        userID,
		RoleID:        roleID,
		RoleName:      "fuzz-role",
		Justification: "fuzz break-glass review path",
		State:         core.BreakGlassRevoked,
	})
	if err != nil {
		return nil, fmt.Errorf("setup CreateBreakGlassActivation: %w", err)
	}
	return map[string]uint{"projectID": proj.Data.ID, "activationID": activation.ID}, nil
}

func restBreakGlassReviewExec(ctx context.Context, w *faultWorld, state any) (opResult, error) {
	s := state.(map[string]uint)
	st, body, err := httpJSON(ctx, w, http.MethodPost,
		fmt.Sprintf("/api/v1/projects/%d/break-glass/%d/review", s["projectID"], s["activationID"]),
		map[string]any{"note": "fuzz review: the activation was used as justified"})
	if err != nil {
		return opResult{}, err
	}
	return httpResult(st, body), nil
}

func init() {
	registerOps("share_self_and_break_glass_review",
		operation{Key: restSelfShareDeleteKey, Setup: selfShareSetup, Execute: restSelfShareDeleteExec},
		operation{Key: restBreakGlassReviewKey, Setup: breakGlassReviewSetup, Execute: restBreakGlassReviewExec},
	)
	registerOverrides("share_self_and_break_glass_review", map[string]overrideEntry{
		restSelfShareDeleteKey:  {StatusFuzzed, "opCatalog[share_self_and_break_glass_review] — ops_share_self_and_break_glass_review_test.go"},
		restBreakGlassReviewKey: {StatusFuzzed, "opCatalog[share_self_and_break_glass_review] — ops_share_self_and_break_glass_review_test.go"},
	})

	// The review fails closed (AUDIT-TX-3 list); the self-removal is an owed revocation.
	auditTx3FailClosedOps = append(auditTx3FailClosedOps, restBreakGlassReviewKey)
	owedAuditMoreOps = append(owedAuditMoreOps, restSelfShareDeleteKey)
	owedAuditExpectedOwedTypes[restSelfShareDeleteKey] = map[string]int{selfShareRemovedAuditEvent: 1}
}
