// auth_budget_degraded_admit_test.go — issue #6331: after one storage error a
// budget is degraded for its window, but an admit whose stored count works must
// keep the normal limit. The fallback limit (limit / fallbackDivisor /
// replicas) belongs only to a count that failed.
package core

import (
	"context"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// degradedAdmitCase is one per-address budget driven through its admit.
type degradedAdmitCase struct {
	name     string
	b        authBudget
	replicas int
	admit    func(c *KeyorixCore, ctx context.Context, ip string) bool
	limited  func(c *KeyorixCore, ctx context.Context, ip string) bool
}

func degradedAdmitCases() []degradedAdmitCase {
	login := func(c *KeyorixCore, ctx context.Context, ip string) bool {
		_, _, ok := c.AdmitLoginAttempt(ctx, ip)
		return ok
	}
	reset := func(c *KeyorixCore, ctx context.Context, ip string) bool { return c.AdmitPasswordResetAttempt(ctx, ip) }
	return []degradedAdmitCase{
		{"login_replicas_1", loginBudget, 1, login, (*KeyorixCore).IsLoginRateLimited},
		{"login_replicas_2", loginBudget, 2, login, (*KeyorixCore).IsLoginRateLimited},
		{"password_reset_divisor_2", passwordResetBudget, 1, reset, (*KeyorixCore).IsPasswordResetRateLimited},
	}
}

// admitUntilRefused admits for ip until the first refusal (at most max) and
// returns how many were admitted.
func admitUntilRefused(c *KeyorixCore, ctx context.Context, tc degradedAdmitCase, ip string, maxN int) int {
	n := 0
	for range maxN {
		if !tc.admit(c, ctx, ip) {
			break
		}
		n++
	}
	return n
}

func TestBudgetAdmit_DegradedWithHealthyStorageKeepsTheNormalLimit(t *testing.T) {
	for _, tc := range degradedAdmitCases() {
		t.Run(tc.name, func(t *testing.T) {
			c, stub, _, _ := newFallbackCore(t)
			ctx := context.Background()
			c.SetAuthRateLimitFallbackReplicas(tc.replicas)

			// One storage error on another key marks the budget degraded.
			stub.down = true
			_ = tc.limited(c, ctx, "198.51.100.200")
			stub.down = false
			require.True(t, c.budgetDegraded(tc.b), "the budget is degraded for its window")

			const ip = "198.51.100.201"
			got := admitUntilRefused(c, ctx, tc, ip, 2*tc.b.limit)
			assert.Equal(t, tc.b.limit, got,
				"storage is healthy, so the stored count decides at the normal limit %d, not the fallback limit %d", tc.b.limit, c.fallbackLimit(tc.b))
			assert.True(t, tc.limited(c, ctx, ip), "the budget is spent at the normal limit")
			assert.LessOrEqual(t, c.authBudgetFallback(tc.b).count(budgetKey(ip), c.now().Add(-tc.b.window), true), tc.b.limit,
				"refused requests leave no mirror behind")
		})
	}
}

func TestBudgetAdmit_CountFailedKeepsTheFallbackLimit(t *testing.T) {
	for _, tc := range degradedAdmitCases() {
		t.Run(tc.name, func(t *testing.T) {
			c, stub, _, _ := newFallbackCore(t)
			ctx := context.Background()
			c.SetAuthRateLimitFallbackReplicas(tc.replicas)
			// Writes land, every count fails.
			c.storage = hooked(stub.inner, &storeHooks{
				CountRecentLoginAttempts: func(corestorage.Storage, context.Context, string, time.Time) (int64, error) {
					return 0, errLoginAttemptsDown
				},
			})
			_ = tc.limited(c, ctx, "198.51.100.210")
			require.True(t, c.budgetDegraded(tc.b))

			const ip = "198.51.100.211"
			limit := c.fallbackLimit(tc.b)
			got := admitUntilRefused(c, ctx, tc, ip, 2*tc.b.limit)
			assert.Equal(t, limit, got, "a failed count is judged on memory at the fallback limit")
			for i := range 2 * tc.b.limit {
				assert.False(t, tc.admit(c, ctx, ip), "attempt %d past the fallback limit is refused", i+1)
			}
			assert.Equal(t, limit, c.authBudgetFallback(tc.b).count(budgetKey(ip), c.now().Add(-tc.b.window), true),
				"only the admitted attempts stay mirrored; refused requests dropped theirs")
		})
	}
}

// Pending admits (mirrored, count not yet judged) fill the key's 4x-limit
// window. A request whose write then fails twice goes through reserveBelow,
// which used to add past the window and evict the oldest admitted mirror, so a
// spent budget was spent again once per round. reserveBelow must refuse at a
// full window.
func TestBudgetAdmit_PendingMirrorsCannotLetAWriteFailureEvictAnAdmittedAttempt(t *testing.T) {
	c, stub, _, _ := newFallbackCore(t)
	ctx := context.Background()
	var failWrites atomic.Bool
	c.storage = hooked(stub.inner, &storeHooks{
		CountRecentLoginAttempts: func(corestorage.Storage, context.Context, string, time.Time) (int64, error) {
			return 0, errLoginAttemptsDown
		},
		ReserveLoginAttempt: func(next corestorage.Storage, ctx context.Context, ip string, at time.Time, key string) (uint, error) {
			if failWrites.Load() {
				return 0, errLoginAttemptsDown
			}
			return next.ReserveLoginAttempt(ctx, ip, at, key)
		},
	})
	_ = c.IsLoginRateLimited(ctx, "198.51.100.250") // degraded
	const ip = "198.51.100.251"
	limit := c.fallbackLimit(loginBudget)
	admit := func() bool { _, _, ok := c.AdmitLoginAttempt(ctx, ip); return ok }
	spent := 0
	for range 2 * limit {
		if !admit() {
			break
		}
		spent++
	}
	require.Equal(t, limit, spent)

	extra := 0
	for round := range 3 {
		pending := 4*loginBudget.limit - c.authBudgetFallback(loginBudget).count(budgetKey(ip), c.now().Add(-loginBudget.window), true)
		// Hold every pending admit after its mirror, inside budgetOthersSpent.
		gateFn := runtime.FuncForPC(reflect.ValueOf((*KeyorixCore).budgetOthersSpent).Pointer()).Name()
		orig := c.now
		var arrived atomic.Int32
		allMirrored, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		c.now = func() time.Time {
			pcs := make([]uintptr, 16)
			frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
			for {
				f, more := frames.Next()
				if f.Function == gateFn && !failWrites.Load() {
					if n := arrived.Add(1); n <= int32(pending) {
						if n == int32(pending) {
							once.Do(func() { close(allMirrored) })
						}
						<-release
					}
					break
				}
				if !more {
					break
				}
			}
			return orig()
		}
		var wg sync.WaitGroup
		var burstAdmitted atomic.Int32
		for range pending {
			wg.Go(func() {
				if admit() {
					burstAdmitted.Add(1)
				}
			})
		}
		allDone := make(chan struct{})
		go func() { wg.Wait(); close(allDone) }()
		select {
		case <-allMirrored:
		case <-allDone:
		case <-time.After(5 * time.Second):
		}
		failWrites.Store(true)
		evictorOK := admit()
		failWrites.Store(false)
		close(release)
		<-allDone
		c.now = orig
		got := 0
		for range 2 * limit {
			if admit() {
				got++
			}
		}
		t.Logf("round %d: pending=%d burstAdmitted=%d evictorOK=%v admitted after the burst=%d", round, pending, burstAdmitted.Load(), evictorOK, got)
		extra += got + int(burstAdmitted.Load())
		if evictorOK {
			extra++
		}
	}
	assert.Zero(t, extra, "a spent budget must not be spent again while the count fails")
}
