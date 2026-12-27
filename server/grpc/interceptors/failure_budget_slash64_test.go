package interceptors

// failure_budget_slash64_test.go -- AUTH-BUDGET-EXACT-1 (F3), the gRPC twin of
// server/middleware's TestTokenAuthFailureBudget_OneSlash64IsOneBudget.

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestGRPCTokenAuthFailureBudget_OneSlash64IsOneBudget(t *testing.T) {
	isolateGRPCAuthFailureLimiter(t)

	const n = 1000
	refused := 0
	for i := range n {
		if !recordGRPCTokenAuthFailure(fmt.Sprintf("2001:db8:45:1:%x:%x::1", i/256, i%256)) {
			refused++
		}
	}
	assert.GreaterOrEqual(t, refused, n-grpcTokenAuthFailureBurst-2, "addresses of one /64 share one failure budget")
	assert.True(t, recordGRPCTokenAuthFailure("2001:db8:45:2::1"), "another /64 has its own budget")
	for range grpcTokenAuthFailureBurst {
		recordGRPCTokenAuthFailure("::ffff:198.51.100.62")
	}
	assert.False(t, recordGRPCTokenAuthFailure("198.51.100.62"), "the IPv4-mapped form and the IPv4 form share one budget")
}
