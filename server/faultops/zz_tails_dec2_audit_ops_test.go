package faultops

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TEST-TAILS-DEC-2 item 2 (#5335): the anomaly-alert acknowledgement, which
// inventory_overrides_test.go left StatusPending. The acknowledgement and its audit
// row commit in one transaction (core.AcknowledgeAnomalyAlert, #4718), so every
// fault must leave the alert open with no row, or acknowledged with its row.
//
// NOT here, on purpose: POST /api/v1/audit/checkpoint and its gRPC twin
// (WriteAuditCheckpoint). They were driven through the same sweep and it reported
// oracle (a)/(d) violations on the high-water-mark step that follows the checkpoint
// row (CompareAndSetSystemMetadata, GetSystemMetadata, CreateAuditCheckpoint
// effect-then-error), plus a panic there that answers an error with the checkpoint
// committed. Judging them needs a harness decision (the signed columns differ between
// the reference and faulted worlds, each with its own key) and may need a production
// change, neither of which this test-only session may make; they stay StatusPending.
// See the session report.

func init() {
	registerOps("zz_tails_dec2",
		operation{
			Key: "REST POST /api/v1/audit/anomalies/{id}/acknowledge",
			Setup: func(_ context.Context, w *faultWorld) (any, error) {
				alert := &models.AnomalyAlert{
					SecretName: "fuzz-secret", AlertType: "new_ip", Severity: "medium",
					Description: "fuzz anomaly", AccessedBy: "fuzz-user", IPAddress: "192.0.2.7",
					DetectedAt: time.Now().UTC(),
				}
				if err := w.db.Create(alert).Error; err != nil {
					return nil, fmt.Errorf("seeding anomaly alert: %w", err)
				}
				return alert.ID, nil
			},
			Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
				st, body, err := httpJSON(ctx, w, http.MethodPost, fmt.Sprintf("/api/v1/audit/anomalies/%d/acknowledge", state.(uint)), nil)
				if err != nil {
					return opResult{}, err
				}
				return httpResult(st, body), nil
			},
		},
	)
	registerOverrides("zz_tails_dec2_audit", map[string]overrideEntry{
		"REST POST /api/v1/audit/anomalies/{id}/acknowledge": {StatusFuzzed, "opCatalog[zz_tails_dec2] — zz_tails_dec2_audit_ops_test.go"},
	})
}
