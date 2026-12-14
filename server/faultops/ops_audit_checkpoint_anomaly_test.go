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

// FAULTOPS-COVERAGE-2 family 1 (#5335): the on-demand audit checkpoint (REST and gRPC)
// and the anomaly-alert acknowledge, which inventory_overrides_test.go left StatusPending.
//
//   - The checkpoint signs the verified chain head with a KEK-derived key, so Setup turns
//     encryption on (without it the route answers 412 and writes nothing, a vacuous run).
//     It writes the audit_checkpoints row and the audit verification state under the
//     checkpoint lock; a fault must leave neither half behind without the other.
//   - The acknowledge dismisses a detection record, so the flag and its
//     security.anomaly_acknowledged row commit in one transaction and the op fails
//     closed (#4718): it is in auditTx3FailClosedOps below.
const (
	restAuditCheckpointKey = "REST POST /api/v1/audit/checkpoint"
	grpcAuditCheckpointKey = "GRPC keyorix.v1.AuditService.WriteAuditCheckpoint"
	restAnomalyAckKey      = "REST POST /api/v1/audit/anomalies/{id}/acknowledge"
)

func auditCheckpointSetup(_ context.Context, w *faultWorld) (any, error) {
	if err := w.ensureEncryption(); err != nil {
		return nil, fmt.Errorf("ensureEncryption: %w", err)
	}
	return nil, nil
}

func restAuditCheckpointExec(ctx context.Context, w *faultWorld, _ any) (opResult, error) {
	st, body, err := httpJSON(ctx, w, http.MethodPost, "/api/v1/audit/checkpoint", nil)
	if err != nil {
		return opResult{}, err
	}
	return httpResult(st, body), nil
}

func grpcAuditCheckpointExec(_ context.Context, w *faultWorld, _ any) (opResult, error) {
	_, err := pb.NewAuditServiceClient(w.grpcConn).WriteAuditCheckpoint(w.grpcCtx, &emptypb.Empty{})
	return grpcOpResult(err), nil
}

// anomalyAckSetup seeds one open alert (setup runs unfaulted) and returns its id.
func anomalyAckSetup(_ context.Context, w *faultWorld) (any, error) {
	alert := &models.AnomalyAlert{
		SecretNodeID: 1, SecretName: "fuzz-anomaly-secret", AlertType: "new_ip", Severity: "low",
		Description: "fuzz seeded alert", AccessedBy: "fuzz", IPAddress: "198.51.100.7", DetectedAt: time.Now().UTC(),
	}
	if err := w.db.Create(alert).Error; err != nil {
		return nil, fmt.Errorf("seeding anomaly alert: %w", err)
	}
	return alert.ID, nil
}

func restAnomalyAckExec(ctx context.Context, w *faultWorld, state any) (opResult, error) {
	st, body, err := httpJSON(ctx, w, http.MethodPost, fmt.Sprintf("/api/v1/audit/anomalies/%d/acknowledge", state.(uint)), nil)
	if err != nil {
		return opResult{}, err
	}
	return httpResult(st, body), nil
}

func init() {
	registerOps("audit_checkpoint_anomaly",
		operation{Key: restAuditCheckpointKey, Setup: auditCheckpointSetup, Execute: restAuditCheckpointExec},
		operation{Key: grpcAuditCheckpointKey, Setup: auditCheckpointSetup, Execute: grpcAuditCheckpointExec},
		operation{Key: restAnomalyAckKey, Setup: anomalyAckSetup, Execute: restAnomalyAckExec},
	)
	registerOverrides("audit_checkpoint_anomaly", map[string]overrideEntry{
		restAuditCheckpointKey: {StatusFuzzed, "opCatalog[audit_checkpoint_anomaly] — ops_audit_checkpoint_anomaly_test.go, swept by TestFaultopsCoverage2Sweep"},
		grpcAuditCheckpointKey: {StatusFuzzed, "opCatalog[audit_checkpoint_anomaly] — ops_audit_checkpoint_anomaly_test.go, swept by TestFaultopsCoverage2Sweep"},
		restAnomalyAckKey:      {StatusFuzzed, "opCatalog[audit_checkpoint_anomaly] — ops_audit_checkpoint_anomaly_test.go, swept by TestFaultopsCoverage2Sweep"},
	})
	// The acknowledge and its row are one transaction, fail closed (#4718).
	auditTx3FailClosedOps = append(auditTx3FailClosedOps, restAnomalyAckKey)
	faultopsCoverage2SweepOps = append(faultopsCoverage2SweepOps, restAuditCheckpointKey, grpcAuditCheckpointKey, restAnomalyAckKey)
	// FuzzAuditCompleteness: writing a checkpoint appends the signed AuditCheckpoint anchor
	// (the audit log's own tamper evidence), not an AuditEvent; the anchor row is what the
	// op leaves behind and what the checkpoint oracle (auditCheckpointPairIntact) judges.
	knownUnauditedOperations[restAuditCheckpointKey] = true
	knownUnauditedOperations[grpcAuditCheckpointKey] = true
}
