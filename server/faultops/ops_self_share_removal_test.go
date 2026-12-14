package faultops

import (
	"context"
	"fmt"
	"net/http"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// FAULTOPS-COVERAGE-2 family 3 (#5335): DELETE /api/v1/secrets/{id}/self-share. The caller
// (the acting admin, user 1) drops a share it RECEIVED. RemoveSelfFromShare is a narrowing
// revocation: the share row delete and its audit row commit in one withOwedAuditMutation
// transaction, and when the audit log is refusing writes the row is owed rather than blocking
// the revocation (AUDIT-TX-3), so the op is also a member of auditTx3RevocationOps and has a
// pinned owed type.
const restSelfShareRemovalKey = "REST DELETE /api/v1/secrets/{id}/self-share"

func selfShareSetup(ctx context.Context, w *faultWorld) (any, error) {
	secretID, err := createSecretForFuzz(ctx, w)
	if err != nil {
		return nil, err
	}
	ownerID, err := createUserForFuzz(ctx, w, "fuzz-self-share-owner")
	if err != nil {
		return nil, err
	}
	// The admin is the recipient; the share is seeded directly, since ShareSecret refuses
	// a share to oneself and the admin is the secret's owner.
	rec := &models.ShareRecord{SecretID: secretID, OwnerID: ownerID, RecipientID: 1, Permission: "read"}
	if err := w.db.Create(rec).Error; err != nil {
		return nil, fmt.Errorf("seed received share: %w", err)
	}
	return secretID, nil
}

func selfShareExec(ctx context.Context, w *faultWorld, state any) (opResult, error) {
	st, body, err := httpJSON(ctx, w, http.MethodDelete, fmt.Sprintf("/api/v1/secrets/%d/self-share", state.(uint)), nil)
	if err != nil {
		return opResult{}, err
	}
	return httpResult(st, body), nil
}

func init() {
	registerOps("self_share", operation{Key: restSelfShareRemovalKey, Setup: selfShareSetup, Execute: selfShareExec})
	registerOverrides("self_share", map[string]overrideEntry{
		restSelfShareRemovalKey: {StatusFuzzed, "opCatalog[self_share] — ops_self_share_removal_test.go, swept by TestFaultopsCoverage2Sweep"},
	})
	auditTx3RevocationOps = append(auditTx3RevocationOps, restSelfShareRemovalKey)
	owedAuditExpectedOwedTypes[restSelfShareRemovalKey] = map[string]int{"share_self_removed": 1}
	faultopsCoverage2SweepOps = append(faultopsCoverage2SweepOps, restSelfShareRemovalKey)
}
