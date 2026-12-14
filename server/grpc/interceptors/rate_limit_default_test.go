package interceptors

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/config"
)

// defaultGRPCRateLimit is the per-principal budget a config file without a
// server.grpc.ratelimit block gets from config.Load (25 requests/s, burst 50).
func defaultGRPCRateLimit() config.RateLimitConfig {
	return config.RateLimitConfig{
		Enabled:           true,
		RequestsPerSecond: config.DefaultGRPCRateLimitRequestsPerSecond,
		Burst:             config.DefaultGRPCRateLimitBurst,
	}
}

// The default gRPC budget lets one principal make exactly the default burst of
// unary calls at once and answers the next one ResourceExhausted; another principal
// is unaffected.
func TestGRPCRateLimitInterceptor_DefaultBudgetRejectsAfterBurst(t *testing.T) {
	interceptor := GRPCRateLimitInterceptor(defaultGRPCRateLimit())

	for i := range config.DefaultGRPCRateLimitBurst {
		_, err := interceptor(grpcCtxForUser(1, 0), nil, nil, rlHandler())
		require.NoError(t, err, "call %d is within the default burst of %d", i+1, config.DefaultGRPCRateLimitBurst)
	}
	_, err := interceptor(grpcCtxForUser(1, 0), nil, nil, rlHandler())
	require.Error(t, err, "call %d is past the default burst", config.DefaultGRPCRateLimitBurst+1)
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))

	_, err = interceptor(grpcCtxForUser(2, 0), nil, nil, rlHandler())
	assert.NoError(t, err, "another principal keeps its own full budget")
}

// The stream-open limiter has the same default and its own bucket: exhausting the
// unary budget does not spend the stream budget, and the stream budget rejects after
// the default burst.
func TestStreamRateLimitInterceptor_DefaultBudgetRejectsAfterBurst(t *testing.T) {
	unary := GRPCRateLimitInterceptor(defaultGRPCRateLimit())
	stream := StreamRateLimitInterceptor(defaultGRPCRateLimit())

	for range config.DefaultGRPCRateLimitBurst + 1 {
		_, _ = unary(grpcCtxForUser(1, 0), nil, nil, rlHandler())
	}
	for i := range config.DefaultGRPCRateLimitBurst {
		err := stream(nil, &fakeStream{ctx: grpcCtxForUser(1, 0)}, nil, streamRLHandler())
		require.NoError(t, err, "stream open %d is within the default burst", i+1)
	}
	err := stream(nil, &fakeStream{ctx: grpcCtxForUser(1, 0)}, nil, streamRLHandler())
	require.Error(t, err)
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
}

// An unauthenticated caller is keyed by source IP, never by a principal, so a flood
// from one address cannot spend an authenticated principal's bucket.
func TestGRPCRateLimitInterceptor_UnauthenticatedFloodDoesNotSpendPrincipalBucket(t *testing.T) {
	interceptor := GRPCRateLimitInterceptor(defaultGRPCRateLimit())

	for range 3 * config.DefaultGRPCRateLimitBurst {
		_, _ = interceptor(grpcCtxForIP("203.0.113.9"), nil, nil, rlHandler())
	}
	for i := range config.DefaultGRPCRateLimitBurst {
		_, err := interceptor(grpcCtxForUser(7, 0), nil, nil, rlHandler())
		require.NoError(t, err, "authenticated call %d still has the full budget", i+1)
	}
}
