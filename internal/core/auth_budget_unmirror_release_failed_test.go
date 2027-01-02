package core

// auth_budget_unmirror_release_failed_test.go — #6467: a refused admit whose count
// failed and whose stored release then fails. The stored row stays (storage never
// deleted it), so its mirror must stay counted with it: "a failed release leaves
// both counted" (budgetReleaseStored). The mirror goes only through the release
// that removed the row, never at the refusal (othersAtLimit).

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
)

func TestBudgetAdmit_CountFailedRefusalWithFailedReleaseLeavesBothCounted(t *testing.T) {
	for _, tc := range degradedAdmitCases() {
		t.Run(tc.name, func(t *testing.T) {
			c, stub, _, _ := newFallbackCore(t)
			ctx := context.Background()
			c.SetAuthRateLimitFallbackReplicas(tc.replicas)
			// Writes land, every count fails, and no release succeeds.
			c.storage = hooked(stub.inner, &storeHooks{
				CountRecentLoginAttempts: func(corestorage.Storage, context.Context, string, time.Time) (int64, error) {
					return 0, errLoginAttemptsDown
				},
				ReleaseLoginAttempt: func(corestorage.Storage, context.Context, uint) error {
					return errLoginAttemptsDown
				},
			})
			_ = tc.limited(c, ctx, "198.51.100.220")
			require.True(t, c.budgetDegraded(tc.b))

			const ip = "198.51.100.221"
			limit := c.fallbackLimit(tc.b)
			require.Equal(t, limit, admitUntilRefused(c, ctx, tc, ip, 2*tc.b.limit),
				"the admitted attempts, then the one refusal")

			since := c.now().Add(-tc.b.window)
			stored, err := stub.inner.CountRecentLoginAttempts(ctx, tc.b.prefix+budgetKey(ip), since)
			require.NoError(t, err)
			assert.EqualValues(t, limit+1, stored, "the refused request's stored row stays: its release failed")
			assert.Equal(t, limit+1, c.authBudgetFallback(tc.b).count(budgetKey(ip), since, true),
				"its mirror stays counted with the row, the strict side")
		})
	}
}
