package faultops

import (
	"context"
	"fmt"
	"net/http"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TEST-TAILS-DEC-2 item 2 (#5335): a recipient removing itself from a share, which
// inventory_overrides_test.go left StatusPending. It is a revocation: the share row
// goes in a withOwedAuditMutation, so it is scoped in owedAuditMoreOps and pinned in
// owedAuditExpectedOwedTypes exactly like REST DELETE /api/v1/shares/{id}.

func init() {
	registerOps("zz_tails_dec2",
		operation{
			Key: "REST DELETE /api/v1/secrets/{id}/self-share",
			Setup: func(ctx context.Context, w *faultWorld) (any, error) {
				secretID, err := createSecretNamedForFuzz(ctx, w, "fuzz-self-share-secret")
				if err != nil {
					return nil, err
				}
				admin, err := w.faulty.GetUserByUsername(ctx, "faultadmin")
				if err != nil {
					return nil, fmt.Errorf("setup GetUserByUsername(faultadmin): %w", err)
				}
				ownerID, err := createUserForFuzz(ctx, w, "fuzz-self-share-owner")
				if err != nil {
					return nil, err
				}
				// The harness authenticates as the admin, so the admin is the recipient.
				// The row is written straight to the table: CreateShareRecord insists
				// the share's owner is the secret's owner, and the admin created it.
				if err := w.db.WithContext(ctx).Create(&models.ShareRecord{
					SecretID: secretID, OwnerID: ownerID, RecipientID: admin.ID, Permission: "read",
				}).Error; err != nil {
					return nil, fmt.Errorf("setup share record: %w", err)
				}
				return secretID, nil
			},
			Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
				st, body, err := httpJSON(ctx, w, http.MethodDelete, fmt.Sprintf("/api/v1/secrets/%d/self-share", state.(uint)), nil)
				if err != nil {
					return opResult{}, err
				}
				return httpResult(st, body), nil
			},
		},
	)
	registerOverrides("zz_tails_dec2_selfshare", map[string]overrideEntry{
		"REST DELETE /api/v1/secrets/{id}/self-share": {StatusFuzzed, "opCatalog[zz_tails_dec2] — zz_tails_dec2_selfshare_ops_test.go"},
	})
}
