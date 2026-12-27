// auth_budget_admit_test.go — AUTH-BUDGET-EXACT-1 (F1): the reservation is the
// check. A per-address budget was read (count) and then spent (insert) in two
// statements, so requests arriving together all read a count under the limit
// and all went ahead: the report measured 30 to 99 password checks per window
// for a login budget of 10. budgetAdmit inserts first and counts everybody
// else, so at most the limit is admitted however many arrive at once.
package core

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// admitBurst runs n concurrent admits released together and returns how many
// were admitted.
func admitBurst(n int, admit func() bool) int {
	start := make(chan struct{})
	var wg sync.WaitGroup
	var admitted atomic.Int32
	for range n {
		wg.Go(func() {
			<-start
			if admit() {
				admitted.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	return int(admitted.Load())
}

func TestBudgetAdmit_ConcurrentBurstAdmitsAtMostTheLimit(t *testing.T) {
	budgetBackends(t, func(t *testing.T, c *KeyorixCore) {
		ctx := context.Background()
		const burst = 64
		for _, tc := range []struct {
			name  string
			ip    string
			b     authBudget
			admit func(ip string) bool
		}{
			{"login", "198.51.100.61", loginBudget, func(ip string) bool { _, _, ok := c.AdmitLoginAttempt(ctx, ip); return ok }},
			{"password_reset", "198.51.100.62", passwordResetBudget, func(ip string) bool { return c.AdmitPasswordResetAttempt(ctx, ip) }},
			{"sso_begin", "198.51.100.63", ssoBeginBudget, func(ip string) bool { return c.AdmitSSOBeginAttempt(ctx, ip) }},
			{"login, one /64", "2001:db8:61::1", loginBudget, nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var seq atomic.Int32
				admit := tc.admit
				if admit == nil { // every request from a different address of one /64
					admit = func(string) bool {
						_, _, ok := c.AdmitLoginAttempt(ctx, fmt.Sprintf("2001:db8:61::%x", seq.Add(1)))
						return ok
					}
				}
				got := admitBurst(burst, func() bool { return admit(tc.ip) })
				t.Logf("%d of %d concurrent requests admitted (budget %d)", got, burst, tc.b.limit)
				assert.LessOrEqual(t, got, tc.b.limit, "%d of %d concurrent requests admitted against a budget of %d", got, burst, tc.b.limit)
				stored, err := c.storage.CountRecentLoginAttempts(ctx, tc.b.prefix+budgetKey(tc.ip), c.now().Add(-tc.b.window))
				require.NoError(t, err)
				assert.EqualValues(t, got, stored, "a refused request releases its reservation: the stored rows are the admitted ones")

				// A burst larger than the budget may be refused below the limit
				// (each request counts the others' reservations before they are
				// released: the strict side). A burst no larger than what is left
				// counts at most limit-1 others and is admitted in full.
				left := tc.b.limit - got
				assert.Equal(t, left, admitBurst(left, func() bool { return admit(tc.ip) }), "a burst within the remaining budget is admitted in full")
				assert.False(t, admit(tc.ip), "and then the budget is spent")
			})
		}
	})
}

func TestBudgetAdmit_SequentialAdmitsExactlyTheLimit(t *testing.T) {
	budgetBackends(t, func(t *testing.T, c *KeyorixCore) {
		ctx := context.Background()
		var ids []uint
		for i := range LoginMaxAttempts {
			id, reserved, ok := c.AdmitLoginAttempt(ctx, "192.0.2.71")
			require.True(t, ok && reserved, "attempt %d is within the budget", i+1)
			ids = append(ids, id)
		}
		_, _, ok := c.AdmitLoginAttempt(ctx, "192.0.2.71")
		assert.False(t, ok, "the attempt past the budget is refused")
		assert.True(t, c.IsLoginRateLimited(ctx, "192.0.2.71"), "the refusal left the budget spent, not over-spent")

		c.ReleaseLoginAttempt(ctx, ids[0])
		_, _, ok = c.AdmitLoginAttempt(ctx, "192.0.2.71")
		assert.True(t, ok, "a released slot can be taken again")

		_, reserved, ok := c.AdmitLoginAttempt(ctx, "")
		assert.True(t, ok)
		assert.False(t, reserved, "an empty address is never limited and holds nothing")
	})
}

// With the budget's storage failing, the fallback holds the same bound under
// concurrency, and a refused request takes nothing from it.
func TestBudgetAdmit_StorageDownStillAdmitsAtMostTheLimit(t *testing.T) {
	c, stub, _, _ := newFallbackCore(t)
	ctx := context.Background()
	stub.down = true

	got := admitBurst(64, func() bool { _, _, ok := c.AdmitLoginAttempt(ctx, "203.0.113.71"); return ok })
	assert.LessOrEqual(t, got, c.fallbackLimit(loginBudget))
	assert.Positive(t, got)
	assert.Equal(t, got, c.authBudgetFallback(loginBudget).count(budgetKey("203.0.113.71"), c.now().Add(-loginBudget.window), true),
		"refused requests released their fallback reservations")
}
