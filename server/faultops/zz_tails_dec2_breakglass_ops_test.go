package faultops

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TEST-TAILS-DEC-2 item 2 (#5335): the break-glass post-activation review, which
// inventory_overrides_test.go left StatusPending. The review and its
// break_glass.reviewed row commit in one fail-closed transaction (#4718), so every
// fault must leave the activation unreviewed with no row, or reviewed with its row.

func init() {
	registerOps("zz_tails_dec2",
		operation{
			Key: "REST POST /api/v1/projects/{id}/break-glass/{activationId}/review",
			Setup: func(ctx context.Context, w *faultWorld) (any, error) {
				pStatus, pBody, err := httpJSON(ctx, w, http.MethodPost, "/api/v1/projects", map[string]any{"name": "fuzz-bg-review-project"})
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
				userID, err := createUserForFuzz(ctx, w, "fuzz-bg-review-user")
				if err != nil {
					return nil, err
				}
				roleID, err := createRoleForFuzz(ctx, w)
				if err != nil {
					return nil, err
				}
				// A revoked, unreviewed activation of ANOTHER user: the admin that the
				// harness authenticates as is the independent reviewer.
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
			},
			Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
				s := state.(map[string]uint)
				st, body, err := httpJSON(ctx, w, http.MethodPost,
					fmt.Sprintf("/api/v1/projects/%d/break-glass/%d/review", s["projectID"], s["activationID"]),
					map[string]any{"note": "fuzz review: reason checked, access was proportionate"})
				if err != nil {
					return opResult{}, err
				}
				return httpResult(st, body), nil
			},
		},
	)
	registerOverrides("zz_tails_dec2_breakglass", map[string]overrideEntry{
		"REST POST /api/v1/projects/{id}/break-glass/{activationId}/review": {StatusFuzzed, "opCatalog[zz_tails_dec2] — zz_tails_dec2_breakglass_ops_test.go"},
	})
}
