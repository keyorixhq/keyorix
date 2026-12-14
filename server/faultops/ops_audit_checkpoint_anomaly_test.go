package faultops

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

// Audit checkpoint and anomaly acknowledge (FAULTOPS-COVERAGE-1, #5335).
//
//   - POST /api/v1/audit/checkpoint and gRPC AuditService.WriteAuditCheckpoint sign
//     a checkpoint of the verified chain head and save the verification state
//     under WithAuditCheckpointLock. Signing needs the KEK, so Setup wires
//     encryption (ensureEncryption), as the MFA ops do. A fault at any storage
//     call must leave the checkpoint and the state row either both written or
//     both absent, never one without the other.
//   - POST /api/v1/audit/anomalies/{id}/acknowledge flips the alert and writes its
//     security.anomaly_acknowledged row in ONE transaction (#4718, fail closed): a
//     fault must leave the alert open with no row, or acknowledged with its row.
//
// The alert is inserted straight into the table: the detector that normally
// creates one needs access history this world does not have. Setup runs unfaulted.
const (
	restWriteAuditCheckpointKey = "REST POST /api/v1/audit/checkpoint"
	grpcWriteAuditCheckpointKey = "GRPC keyorix.v1.AuditService.WriteAuditCheckpoint"
	restAckAnomalyKey           = "REST POST /api/v1/audit/anomalies/{id}/acknowledge"
)

func auditCheckpointSetup(ctx context.Context, w *faultWorld) (any, error) {
	if err := w.ensureEncryption(); err != nil {
		return nil, fmt.Errorf("setup: encryption for signed checkpoints: %w", err)
	}
	return nil, nil
}

// anomalyAlertSetup inserts one open alert and returns its id.
func anomalyAlertSetup(ctx context.Context, w *faultWorld) (any, error) {
	secretID, err := createSecretForFuzz(ctx, w)
	if err != nil {
		return nil, err
	}
	alert := models.AnomalyAlert{
		SecretNodeID: secretID,
		SecretName:   "fuzz-anomaly-secret",
		AlertType:    "new_ip",
		Severity:     "low",
		Description:  "fuzz setup alert",
		AccessedBy:   "fuzz-anomaly-user",
		IPAddress:    "203.0.113.7",
		DetectedAt:   time.Now().UTC(),
	}
	if err := w.db.WithContext(ctx).Create(&alert).Error; err != nil {
		return nil, fmt.Errorf("setup: inserting anomaly alert: %w", err)
	}
	return alert.ID, nil
}

func init() {
	registerOps("audit_checkpoint_anomaly",
		operation{
			Key:   restWriteAuditCheckpointKey,
			Setup: auditCheckpointSetup,
			Execute: func(ctx context.Context, w *faultWorld, _ any) (opResult, error) {
				st, body, err := httpJSON(ctx, w, http.MethodPost, "/api/v1/audit/checkpoint", nil)
				if err != nil {
					return opResult{}, err
				}
				return httpResult(st, body), nil
			},
		},
		operation{
			Key:   grpcWriteAuditCheckpointKey,
			Setup: auditCheckpointSetup,
			Execute: func(ctx context.Context, w *faultWorld, _ any) (opResult, error) {
				_, err := pb.NewAuditServiceClient(w.grpcConn).WriteAuditCheckpoint(w.grpcCtx, &emptypb.Empty{})
				return grpcOpResult(err), nil
			},
		},
		operation{
			Key:   restAckAnomalyKey,
			Setup: anomalyAlertSetup,
			Execute: func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
				st, body, err := httpJSON(ctx, w, http.MethodPost, fmt.Sprintf("/api/v1/audit/anomalies/%d/acknowledge", state.(uint)), nil)
				if err != nil {
					return opResult{}, err
				}
				return httpResult(st, body), nil
			},
		},
	)
	registerOverrides("audit_checkpoint_anomaly", map[string]overrideEntry{
		restWriteAuditCheckpointKey: {StatusFuzzed, "opCatalog[audit_checkpoint_anomaly] — ops_audit_checkpoint_anomaly_test.go"},
		grpcWriteAuditCheckpointKey: {StatusFuzzed, "opCatalog[audit_checkpoint_anomaly] — ops_audit_checkpoint_anomaly_test.go"},
		restAckAnomalyKey:           {StatusFuzzed, "opCatalog[audit_checkpoint_anomaly] — ops_audit_checkpoint_anomaly_test.go"},
	})
}
