// login_budget_exact_concurrency_test.go — AUTH-BUDGET-EXACT-1 (F1): the
// per-address budgets hold under concurrent requests. The login budget was read
// (count) and then spent (insert) in two statements, so a burst from one address
// all read a count under 10 and all ran the password check: the report measured
// 30 to 99 credential checks per window on SQLite and PostgreSQL. INV-HTTP-19
// claimed the reservation closed this race, and its guard
// (TestLogin_ConcurrentBurst_RateLimitBoundsCredentialChecks) never asserted
// the ceiling. These tests do, through the real handlers, on storage built by
// the production factory (a SQLite file with its real connection pool, and a
// PostgreSQL schema when KEYORIX_TEST_PG_DSN is set).
package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	appstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// budgetBurst serves n requests from fresh goroutines released together and
// returns the status codes seen, by count.
func budgetBurst(n int, serve func(i int) int) map[int]int {
	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for i := range n {
		wg.Go(func() {
			<-start
			code := serve(i)
			mu.Lock()
			codes[code]++
			mu.Unlock()
		})
	}
	close(start)
	wg.Wait()
	return codes
}

func newBudgetBackendHandler(t *testing.T, backend string) (*AuthHandler, *store.LocalStorage) {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	t.Cleanup(i18n.ResetForTesting)
	st, err := appstorage.NewStorageFactory().CreateStorage(scimNameCollisionConfig(t, backend))
	require.NoError(t, err)
	ls, ok := st.(*store.LocalStorage)
	require.True(t, ok, "%T", st)
	t.Cleanup(func() { _ = ls.Close() })
	return NewAuthHandler(core.NewKeyorixCore(st), false), ls
}

func TestLogin_ConcurrentBurst_AtMostTheBudgetOfCredentialChecks(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			h, ls := newBudgetBackendHandler(t, backend)
			const burst = 64
			body := `{"username":"nobody-burst","password":"wrong-password"}`
			for round, ip := range []string{"203.0.113.151", "203.0.113.152", "203.0.113.153", "2001:db8:151::"} {
				v6 := strings.HasSuffix(ip, "::")
				codes := budgetBurst(burst, func(i int) int {
					req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(body))
					if v6 { // every request from a different address of one /64
						req.RemoteAddr = fmt.Sprintf("[%s%x]:443", ip, i+1)
					} else {
						req.RemoteAddr = fmt.Sprintf("%s:%d", ip, 40000+i)
					}
					w := httptest.NewRecorder()
					h.Login(w, req)
					return w.Code
				})
				t.Logf("round %d (%s): %v", round, ip, codes)
				checks := codes[http.StatusUnauthorized]
				assert.LessOrEqual(t, checks, core.LoginMaxAttempts,
					"%d of %d concurrent wrong-password logins from one address ran the credential check; the budget is %d", checks, burst, core.LoginMaxAttempts)
				assert.Equal(t, burst, checks+codes[http.StatusTooManyRequests], "every answer is 401 or 429: %v", codes)

				var rows int64
				key := core.LoginBudgetKey(ip)
				if v6 {
					key = core.LoginBudgetKey(ip + "1")
				}
				require.NoError(t, ls.DB().Model(&models.LoginAttempt{}).Where("ip = ?", key).Count(&rows).Error)
				assert.EqualValues(t, checks, rows, "the stored attempts are the credential checks: refused requests released theirs")
			}
		})
	}
}

// The other two count-then-insert budgets, password reset and SSO begin, hold
// the same way.
func TestPasswordResetAndSSOBegin_ConcurrentBurst_AtMostTheBudget(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			h, _ := newBudgetBackendHandler(t, backend)
			const burst = 64
			for _, tc := range []struct {
				name  string
				limit int
				serve func(i int) int
			}{
				{"password_reset", core.PasswordResetMaxAttempts, func(i int) int {
					req := httptest.NewRequest(http.MethodPost, "/auth/password-reset", strings.NewReader(`{"email":"nobody@example.com"}`))
					req.RemoteAddr = fmt.Sprintf("198.51.100.152:%d", 40000+i)
					w := httptest.NewRecorder()
					h.PasswordReset(w, req)
					return w.Code
				}},
				{"sso_begin", core.SSOBeginMaxAttempts, func(i int) int {
					req := httptest.NewRequest(http.MethodGet, "/auth/sso/none/login", nil)
					req.RemoteAddr = fmt.Sprintf("198.51.100.153:%d", 40000+i)
					w := httptest.NewRecorder()
					h.BeginSSO(w, req)
					return w.Code
				}},
			} {
				codes := budgetBurst(burst, tc.serve)
				t.Logf("%s: %v", tc.name, codes)
				assert.LessOrEqual(t, burst-codes[http.StatusTooManyRequests], tc.limit,
					"%s: %d of %d concurrent requests got past the budget of %d", tc.name, burst-codes[http.StatusTooManyRequests], burst, tc.limit)
			}
		})
	}
}

// The burst limit is not a pacing rule: requests one after another are admitted
// up to the budget, as before.
func TestLogin_SequentialAttemptsStillGetTheWholeBudget(t *testing.T) {
	h, _ := newBudgetBackendHandler(t, "sqlite")
	body := `{"username":"nobody-seq","password":"wrong-password"}`
	for i := range core.LoginMaxAttempts + 1 {
		req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(body))
		req.RemoteAddr = "192.0.2.154:1"
		w := httptest.NewRecorder()
		h.Login(w, req)
		want := http.StatusUnauthorized
		if i == core.LoginMaxAttempts {
			want = http.StatusTooManyRequests
		}
		require.Equal(t, want, w.Code, "attempt %d", i+1)
	}
}
