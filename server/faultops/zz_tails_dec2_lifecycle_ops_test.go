package faultops

import (
	"context"
	"fmt"
	"net/http"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TEST-TAILS-DEC-2 item 2 (#5335): the setup-link resends, which
// inventory_overrides_test.go left StatusPending. Their one by-design outcome, the
// #4963 display record, has its rows in
// oracle_a_by_design_entry_display_record_resend_test.go.
//
// NOT here, on purpose: REST POST /api/v1/users/{id}/reissue-one-time-password and its
// gRPC twin. The sweep drove the REST op and the oracles reported (a)/(d) violations on
// LockUserForUpdate#3 and LogAuditEvent#2 (an error answer with the narrowing commit
// landed) that need the split-commit rule judged, not a row written to silence them.
// They stay StatusPending; see the session report.

func init() {
	registerOps("zz_tails_dec2",
		operation{
			Key: "REST POST /api/v1/users/{id}/resend-setup-link",
			Setup: func(ctx context.Context, w *faultWorld) (any, error) {
				return createUserForFuzz(ctx, w, "fuzz-resend-setup-user")
			},
			Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
				st, body, err := httpJSON(ctx, w, http.MethodPost, fmt.Sprintf("/api/v1/users/%d/resend-setup-link", state.(uint)), nil)
				if err != nil {
					return opResult{}, err
				}
				return httpResult(st, body), nil
			},
		},
		operation{
			Key: "REST POST /api/v1/projects/{id}/invitations/{invitationId}/resend",
			Setup: func(ctx context.Context, w *faultWorld) (any, error) {
				// A pending invitation with no setup token yet, written straight to the
				// table: creating it through the route issues a token, and the resend
				// throttle (minimum interval between issues) then answers 429.
				inv := &models.ProjectInvitation{
					ProjectID: 1, Email: "fuzz-resend-invitee@example.com", Role: "project_viewer",
					State: core.InvitationPending,
				}
				if err := w.db.WithContext(ctx).Create(inv).Error; err != nil {
					return nil, fmt.Errorf("setup invitation: %w", err)
				}
				return inv.ID, nil
			},
			Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
				st, body, err := httpJSON(ctx, w, http.MethodPost, fmt.Sprintf("/api/v1/projects/1/invitations/%d/resend", state.(uint)), nil)
				if err != nil {
					return opResult{}, err
				}
				return httpResult(st, body), nil
			},
		},
	)
	registerOverrides("zz_tails_dec2_lifecycle", map[string]overrideEntry{
		"REST POST /api/v1/users/{id}/resend-setup-link":                    {StatusFuzzed, "opCatalog[zz_tails_dec2] — zz_tails_dec2_lifecycle_ops_test.go"},
		"REST POST /api/v1/projects/{id}/invitations/{invitationId}/resend": {StatusFuzzed, "opCatalog[zz_tails_dec2] — zz_tails_dec2_lifecycle_ops_test.go"},
	})
}
