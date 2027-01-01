package interceptors

import (
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestGRPCRateLimit_NarrowingNotBlockedByOwnReads is the gRPC half of ADR-142
// implementation PR 2: a principal whose budget is spent on reads can still
// revoke a share, and the narrowing bucket is itself bounded.
func TestGRPCRateLimit_NarrowingNotBlockedByOwnReads(t *testing.T) {
	interceptor := GRPCRateLimitInterceptor(config.RateLimitConfig{Enabled: true, RequestsPerSecond: 1, Burst: 2})
	read := &grpc.UnaryServerInfo{FullMethod: "/keyorix.v1.SecretService/ListSecrets"}
	revoke := &grpc.UnaryServerInfo{FullMethod: "/keyorix.v1.ShareService/RevokeShare"}
	ctx := grpcCtxForUser(7, 0)

	for i := range 2 {
		_, err := interceptor(ctx, nil, read, rlHandler())
		require.NoError(t, err, "read %d", i+1)
	}
	_, err := interceptor(ctx, nil, read, rlHandler())
	require.Equal(t, codes.ResourceExhausted, status.Code(err), "the read budget is spent")

	for i := range 2 {
		_, err := interceptor(ctx, nil, revoke, rlHandler())
		require.NoError(t, err, "revoke %d must not be refused by the read budget", i+1)
	}
	_, err = interceptor(ctx, nil, revoke, rlHandler())
	require.Equal(t, codes.ResourceExhausted, status.Code(err), "the narrowing bucket is itself bounded")
}
