package services

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// A client cancel that races the audit stream's re-authorization tick makes the
// storage reads fail with "context canceled". That must not be reported as a
// refusal (PermissionDenied "account is no longer active"): the stream ends
// because the client is gone. Deterministic form of the race that made
// TestAuditService_StreamAuditLogs_RestrictedAccountTerminatesStream_5819/active
// flaky under load.
func TestReauthorizeAuditStream_CanceledContextIsNotARefusal(t *testing.T) {
	svc, _ := newStreamCore(t)
	ctx, cancel := context.WithCancel(authCtx(1, "admin", "audit.read"))
	actor, err := requireUser(ctx)
	require.NoError(t, err)

	require.NoError(t, svc.reauthorizeAuditStream(ctx, actor), "a live context stays authorized")

	cancel()
	err = svc.reauthorizeAuditStream(ctx, actor)
	require.Error(t, err)
	assert.NotEqual(t, codes.PermissionDenied, status.Code(err), "client cancel reported as a refusal: %v", err)
	assert.ErrorIs(t, err, context.Canceled)
}
