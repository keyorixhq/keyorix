package middleware

// failure_budget_slash64_test.go -- AUTH-BUDGET-EXACT-1 (F3), report probe 2:
// failed tokens sent from many addresses of one IPv6 /64 used to land in a
// fresh bucket per address and were never refused.

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTokenAuthFailureBudget_OneSlash64IsOneBudget(t *testing.T) {
	ResetTokenAuthFailureLimiterForTest()
	t.Cleanup(ResetTokenAuthFailureLimiterForTest)

	const n = 1000
	refused := 0
	for i := range n {
		if !recordTokenAuthFailure(fmt.Sprintf("2001:db8:44:1:%x:%x::1", i/256, i%256)) {
			refused++
		}
	}
	// One refill per second may add a token or two while the loop runs.
	assert.GreaterOrEqual(t, refused, n-tokenAuthFailureBurst-2, "addresses of one /64 share one failure budget")
	assert.True(t, recordTokenAuthFailure("2001:db8:44:2::1"), "another /64 has its own budget")
	for range tokenAuthFailureBurst {
		recordTokenAuthFailure("::ffff:198.51.100.61")
	}
	assert.False(t, recordTokenAuthFailure("198.51.100.61"), "the IPv4-mapped form and the IPv4 form share one budget")
}
