package services

// secret_value_audit_unavailable_test.go — FIX-AUDIT-OUTAGE-CONNECT-READ-1 (G10 of the
// ADR-112 audit sweep), gRPC twin of server/http/handlers/secret_read_audit_unavailable_test.go:
// GetSecretValue whose secret.read row cannot be written withholds the value and answers
// Unavailable with reason audit_unavailable, like every other audit refusal. Red before
// the fix: codes.Internal "failed to record audit trail".

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

func TestSecretService_GetSecretValue_AuditRowRefusedIsUnavailable(t *testing.T) {
	r := newSecretTestRig(t)
	ctx := authCtx(1, "owner", "secrets.write", "secrets.read")
	created := r.createSecret(t, ctx, "g10-grpc", "g10-grpc-value")

	var refuse atomic.Bool
	svc := NewSecretService(core.NewKeyorixCore(storagetest.Hooked(store.NewLocalStorage(r.db), &storagetest.StoreHooks{
		LogAuditEventWithAccessLog: func(next storage.Storage, c context.Context, e *models.AuditEvent, al *models.SecretAccessLog) error {
			if refuse.Load() && e.EventType == "secret.read" {
				return assert.AnError
			}
			return next.LogAuditEventWithAccessLog(c, e, al)
		},
	})))

	refuse.Store(true)
	val, err := svc.GetSecretValue(ctx, &pb.GetSecretRequest{Id: created.GetId()})
	require.Error(t, err)
	assert.Nil(t, val, "a refused row must never let the value out")
	st, _ := status.FromError(err)
	require.Equal(t, codes.Unavailable, st.Code(), "an audit outage is retryable, not Internal: %v", err)
	assert.Contains(t, st.Message(), "the value was not returned")
	assert.NotContains(t, st.Message(), assert.AnError.Error(), "the driver cause must not reach the client")
	var reason string
	for _, d := range st.Details() {
		if info, ok := d.(*errdetails.ErrorInfo); ok {
			reason = info.GetReason()
		}
	}
	assert.Equal(t, "audit_unavailable", reason)

	refuse.Store(false)
	val, err = svc.GetSecretValue(ctx, &pb.GetSecretRequest{Id: created.GetId()})
	require.NoError(t, err)
	assert.Equal(t, "g10-grpc-value", val.GetValue())
}
