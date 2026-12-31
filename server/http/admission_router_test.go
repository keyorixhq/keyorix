package http

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/admission"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

// admissionOverloadedBody is ADR-142 section 6's refusal body, spelled out here
// independently of the middleware's constant.
const admissionOverloadedBody = `{"success":false,"error":"Overloaded","message":"The service is temporarily busy. Please retry shortly.","code":503}` + "\n"

// admissionRouter builds the real router over c with the admission limit on
// (max_in_flight slots, max_wait 20ms) and returns it with the limiter it uses,
// so a test can hold slots directly.
func admissionRouter(t *testing.T, c *core.KeyorixCore, adm config.AdmissionConfig, rl config.RateLimitConfig) (http.Handler, *admission.Limiter) {
	t.Helper()
	cfg := &config.Config{}
	adm.Enabled = true
	if adm.MaxWait == "" {
		adm.MaxWait = "20ms"
	}
	cfg.Server.Admission = adm
	cfg.Server.HTTP.RateLimit = rl
	router, err := NewRouter(cfg, c)
	require.NoError(t, err)
	l := admission.For(&cfg.Server.Admission)
	require.NotNil(t, l)
	return router, l
}

func admissionI18n(t *testing.T) {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	t.Cleanup(i18n.ResetForTesting)
}

// admissionCore is newTestCore with i18n ready for createTestToken and the router.
func admissionCore(t *testing.T) *core.KeyorixCore {
	t.Helper()
	admissionI18n(t)
	return newTestCore(t)
}

// holdSlots takes n slots of class from l until the test ends.
func holdSlots(t *testing.T, l *admission.Limiter, class admission.Class, n int) {
	t.Helper()
	for i := range n {
		release, refused := l.Admit(context.Background(), admission.HTTP, class)
		require.Equal(t, admission.Admitted, refused, "holding slot %d", i+1)
		t.Cleanup(release)
	}
}

func admissionDo(router http.Handler, method, path, auth, body string) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	req.RemoteAddr = "198.51.100.60:40000"
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func TestAdmission_RefusesOverLimitWith503RetryAfterAndFixedBody(t *testing.T) {
	c := admissionCore(t)
	auth := "Bearer " + createTestToken(t, c)
	router, l := admissionRouter(t, c, config.AdmissionConfig{MaxInFlight: 1}, config.RateLimitConfig{})

	require.Equal(t, http.StatusOK, admissionDo(router, http.MethodGet, principalRLPath, auth, "").Code, "a free slot admits")

	release, refused := l.Admit(context.Background(), admission.HTTP, admission.Normal)
	require.Equal(t, admission.Admitted, refused)
	w := admissionDo(router, http.MethodGet, principalRLPath, auth, "")
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	require.Equal(t, "2", w.Header().Get("Retry-After"))
	require.Equal(t, "application/json", w.Header().Get("Content-Type"))
	require.Equal(t, admissionOverloadedBody, w.Body.String())

	release()
	require.Equal(t, http.StatusOK, admissionDo(router, http.MethodGet, principalRLPath, auth, "").Code, "admits again once the slot is free")
}

// TestAdmission_RefusedRequestRunsNoHandlerWritesNothing: a write refused by the
// limit leaves no row and no audit row, on SQLite and (with KEYORIX_TEST_PG_DSN)
// PostgreSQL; the same write admitted afterwards does write both, so the counts
// can see a write.
func TestAdmission_RefusedRequestRunsNoHandlerWritesNothing(t *testing.T) {
	for _, w := range fuzzworld.Worlds(t, "admnorow", "file:"+filepath.Join(t.TempDir(), "adm.db")+"?_busy_timeout=5000", 1) {
		t.Run(string(w.Backend), func(t *testing.T) {
			admissionI18n(t)
			c := core.NewKeyorixCore(store.NewLocalStorage(w.DB))
			c.SetBootstrapToken("adm-bootstrap-token")
			ctx := context.Background()
			_, err := c.BootstrapSystem(ctx, &core.BootstrapRequest{Username: "admadmin", Email: "admadmin@example.com", Password: "TestPassword123!", Token: "adm-bootstrap-token"})
			require.NoError(t, err)
			session, _, err := c.Login(ctx, &core.LoginRequest{Username: "admadmin", Password: "TestPassword123!"})
			require.NoError(t, err)
			auth := "Bearer " + session.SessionToken
			router, l := admissionRouter(t, c, config.AdmissionConfig{MaxInFlight: 1}, config.RateLimitConfig{})

			count := func(db *gorm.DB, m any) int64 {
				var n int64
				require.NoError(t, db.Model(m).Count(&n).Error)
				return n
			}
			projects0, audit0 := count(w.DB, &models.Project{}), count(w.DB, &models.AuditEvent{})

			release, refused := l.Admit(ctx, admission.HTTP, admission.Normal)
			require.Equal(t, admission.Admitted, refused)
			resp := admissionDo(router, http.MethodPost, "/api/v1/projects", auth, `{"name":"adm-refused","description":"x"}`)
			require.Equal(t, http.StatusServiceUnavailable, resp.Code, resp.Body.String())
			time.Sleep(200 * time.Millisecond) // let any asynchronous audit write land before counting
			require.Equal(t, projects0, count(w.DB, &models.Project{}), "a refused request writes no row")
			require.Equal(t, audit0, count(w.DB, &models.AuditEvent{}), "a refused request writes no audit row")
			release()

			resp = admissionDo(router, http.MethodPost, "/api/v1/projects", auth, `{"name":"adm-admitted","description":"x"}`)
			require.Less(t, resp.Code, 300, resp.Body.String())
			require.Equal(t, projects0+1, count(w.DB, &models.Project{}), "control: the admitted write is visible to the count")
			require.Eventually(t, func() bool { return count(w.DB, &models.AuditEvent{}) > audit0 }, 5*time.Second, 20*time.Millisecond,
				"control: the admitted write's audit row is visible to the count")
		})
	}
}

// TestAdmission_UnauthenticatedFloodTakesNoSlot: with every slot held, an
// unauthenticated request is answered by Authentication (401), never 503, and
// a flood of them leaves the slots as they were.
func TestAdmission_UnauthenticatedFloodTakesNoSlot(t *testing.T) {
	c := admissionCore(t)
	auth := "Bearer " + createTestToken(t, c)
	router, l := admissionRouter(t, c, config.AdmissionConfig{MaxInFlight: 1}, config.RateLimitConfig{})
	release, refused := l.Admit(context.Background(), admission.HTTP, admission.Normal)
	require.Equal(t, admission.Admitted, refused)

	// Every slot is held: a request that reached the limiter would be a 503. The
	// bad tokens also spend this address's failed-auth budget (429 after it);
	// either answer comes before admission.
	customMiddleware.ResetTokenAuthFailureLimiterForTest()
	t.Cleanup(customMiddleware.ResetTokenAuthFailureLimiterForTest)
	for i := range 50 {
		w := admissionDo(router, http.MethodGet, principalRLPath, "Bearer not-a-real-token-"+strings.Repeat("x", i), "")
		require.Contains(t, []int{http.StatusUnauthorized, http.StatusTooManyRequests}, w.Code, "unauthenticated request %d: %s", i+1, w.Body.String())
		require.Equal(t, http.StatusUnauthorized, admissionDo(router, http.MethodGet, principalRLPath, "", "").Code)
	}
	customMiddleware.ResetTokenAuthFailureLimiterForTest()
	release()
	require.Equal(t, http.StatusOK, admissionDo(router, http.MethodGet, principalRLPath, auth, "").Code,
		"the flood left no slot held")
}

// TestAdmission_OverBudgetCallerGets429WithoutASlot: the per-principal budget
// runs first, so an over-budget caller is answered 429 even while the limiter
// is full (it never waits for or holds a slot), and its refusal is not an
// admission refusal.
func TestAdmission_OverBudgetCallerGets429WithoutASlot(t *testing.T) {
	c := admissionCore(t)
	auth := "Bearer " + createTestToken(t, c)
	router, l := admissionRouter(t, c, config.AdmissionConfig{MaxInFlight: 1}, config.RateLimitConfig{Enabled: true, RequestsPerSecond: 1, Burst: 1})
	require.Equal(t, http.StatusOK, admissionDo(router, http.MethodGet, principalRLPath, auth, "").Code, "spends the budget")

	release, refused := l.Admit(context.Background(), admission.HTTP, admission.Normal)
	require.Equal(t, admission.Admitted, refused)
	defer release()
	start := time.Now()
	w := admissionDo(router, http.MethodGet, principalRLPath, auth, "")
	require.Equal(t, http.StatusTooManyRequests, w.Code, w.Body.String())
	require.Less(t, time.Since(start), 15*time.Millisecond, "a 429 does not wait max_wait for a slot")
}

// TestAdmission_ProbesMetricsAndAuthRoutesOutside: with every slot held, the
// probes, /metrics and the unauthenticated /auth routes are never 503.
func TestAdmission_ProbesMetricsAndAuthRoutesOutside(t *testing.T) {
	c := admissionCore(t)
	createTestToken(t, c)
	router, l := admissionRouter(t, c, config.AdmissionConfig{MaxInFlight: 1}, config.RateLimitConfig{})
	holdSlots(t, l, admission.Normal, 1)

	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/health", ""},
		{http.MethodGet, "/readyz", ""},
		{http.MethodGet, "/metrics", ""},
		{http.MethodGet, "/status", ""},
		{http.MethodGet, "/api/v1/version", ""},
		{http.MethodPost, "/auth/login", `{"username":"testadmin","password":"TestPassword123!"}`},
		{http.MethodPost, "/api/v1/auth/login", `{"username":"testadmin","password":"TestPassword123!"}`},
	} {
		w := admissionDo(router, tc.method, tc.path, "", tc.body)
		require.NotEqual(t, http.StatusServiceUnavailable, w.Code, "%s %s: %s", tc.method, tc.path, w.Body.String())
	}
}

// TestAdmission_ExportSubLimit: with the one export slot held, an export is
// refused while a normal request still gets one of the free normal slots.
func TestAdmission_ExportSubLimit(t *testing.T) {
	c := admissionCore(t)
	auth := "Bearer " + createTestToken(t, c)
	router, l := admissionRouter(t, c, config.AdmissionConfig{MaxInFlight: 4, ExportMaxInFlight: 1}, config.RateLimitConfig{})

	require.Equal(t, http.StatusOK, admissionDo(router, http.MethodGet, "/api/v1/audit/export.csv", auth, "").Code, "a free export slot admits")
	holdSlots(t, l, admission.Export, 1)
	for _, p := range []string{"/api/v1/audit/export.csv", "/api/v1/audit/export", "/api/v1/secrets/inventory.csv"} {
		w := admissionDo(router, http.MethodGet, p, auth, "")
		require.Equal(t, http.StatusServiceUnavailable, w.Code, p)
		require.Equal(t, admissionOverloadedBody, w.Body.String(), p)
	}
	require.Equal(t, http.StatusOK, admissionDo(router, http.MethodGet, principalRLPath, auth, "").Code, "normal slots are still free")
}

// TestAdmission_NarrowingAndEmergencyRoutesNeverRefused: with every slot held,
// each narrowing and emergency route of ADR-142 section 3 is still served. The
// list is the ADR's, written out here independently of internal/admission's
// table, so dropping a row from the table turns this red. A normal route is the
// control: it is refused with the Overloaded body.
func TestAdmission_NarrowingAndEmergencyRoutesNeverRefused(t *testing.T) {
	c := admissionCore(t)
	auth := "Bearer " + createTestToken(t, c)
	router, l := admissionRouter(t, c, config.AdmissionConfig{MaxInFlight: 1}, config.RateLimitConfig{})
	holdSlots(t, l, admission.Normal, 1)

	w := admissionDo(router, http.MethodGet, principalRLPath, auth, "")
	require.Equal(t, http.StatusServiceUnavailable, w.Code, "control: a normal route is refused")
	require.Equal(t, admissionOverloadedBody, w.Body.String())

	for _, tc := range []struct{ method, path, body string }{
		// Narrowing.
		{http.MethodDelete, "/api/v1/auth/sessions/999999", ""},
		{http.MethodDelete, "/api/v1/auth/tokens/999999", ""},
		{http.MethodDelete, "/api/v1/auth/tokens/expired", ""},
		{http.MethodPost, "/api/v1/auth/end-impersonation", ""},
		{http.MethodPost, "/api/v1/users/999999/suspend", "{}"},
		{http.MethodPost, "/api/v1/users/999999/revoke-sessions", "{}"},
		{http.MethodDelete, "/api/v1/projects/999999/machine-identities/999999/tokens/999999", ""},
		{http.MethodPost, "/api/v1/secrets/999999/suspend", "{}"},
		{http.MethodPost, "/api/v1/projects/999999/secrets/suspend-all", "{}"},
		{http.MethodDelete, "/api/v1/secrets/999999/acl/999999", ""},
		{http.MethodDelete, "/api/v1/shares/999999", ""},
		{http.MethodPost, "/api/v1/dynamic-secrets/leases/999999/revoke", "{}"},
		{http.MethodPost, "/api/v1/dynamic-secrets/leases/999999/revoke-own", "{}"},
		{http.MethodPost, "/api/v1/dynamic-secrets/configs/999999/revoke-all", "{}"},
		{http.MethodPost, "/api/v1/projects/999999/access-review/revoke", "{}"},
		{http.MethodDelete, "/api/v1/projects/999999/invitations/999999", ""},
		{http.MethodDelete, "/api/v1/user-roles", "{}"},
		{http.MethodDelete, "/api/v1/projects/999999/machine-identities/999999/roles/999999", ""},
		{http.MethodDelete, "/api/v1/groups/999999/members/999999", ""},
		{http.MethodDelete, "/api/v1/groups/999999/roles/999999", ""},
		// Emergency.
		{http.MethodPost, "/api/v1/projects/999999/break-glass", "{}"},
		{http.MethodPost, "/api/v1/projects/999999/break-glass/999999/revoke", "{}"},
	} {
		w := admissionDo(router, tc.method, tc.path, auth, tc.body)
		require.NotEqual(t, http.StatusServiceUnavailable, w.Code, "%s %s must never be refused: %s", tc.method, tc.path, w.Body.String())
	}
}
