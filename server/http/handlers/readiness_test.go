package handlers

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/admission"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

func TestReadinessCheck(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)

	// This test exercises a genuine state transition (DB reachable -> severed)
	// across two calls to the SAME handler instance, so it must defeat
	// readiness.go's short-TTL cache (#G82) between subtests — a fake clock
	// that jumps forward stands in for a real sleep.
	fakeNow := time.Now()
	readinessNow = func() time.Time { return fakeNow }
	t.Cleanup(func() { readinessNow = time.Now })

	h := ReadinessCheck(core.NewKeyorixCore(store.NewLocalStorage(db)), nil)

	t.Run("reports ready when the database is reachable", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		w := httptest.NewRecorder()
		h(w, req)

		require.Equal(t, http.StatusOK, w.Code)
		assert.Contains(t, w.Body.String(), `"status":"ready"`)
	})

	t.Run("reports 503 not_ready when the database is unreachable", func(t *testing.T) {
		require.NoError(t, sqlDB.Close())            // sever the DB connection → SELECT 1 fails
		fakeNow = fakeNow.Add(2 * readinessCacheTTL) // force the cached "ready" result to expire
		req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		w := httptest.NewRecorder()
		h(w, req)

		require.Equal(t, http.StatusServiceUnavailable, w.Code)
		assert.Contains(t, w.Body.String(), `"status":"not_ready"`)
	})
}

// TestReadinessCheck_CachesWithinTTL is #G82: within the cache window, a flood
// of requests must reuse the last real DB check result instead of hitting the
// database on every single call — bounding the DB round trips an unauthenticated
// flood can force, without ever risking a false "too many requests" rejection
// that would make an orchestrator wrongly conclude a healthy replica is unready.
func TestReadinessCheck_CachesWithinTTL(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)

	fakeNow := time.Now()
	readinessNow = func() time.Time { return fakeNow }
	t.Cleanup(func() { readinessNow = time.Now })

	h := ReadinessCheck(core.NewKeyorixCore(store.NewLocalStorage(db)), nil)

	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	w := httptest.NewRecorder()
	h(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	// Sever the DB connection, but stay WITHIN the cache TTL — a flood of
	// calls here must still return the cached "ready" result, not a fresh
	// (now-failing) check.
	require.NoError(t, sqlDB.Close())
	for range 10 {
		req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		w := httptest.NewRecorder()
		h(w, req)
		require.Equal(t, http.StatusOK, w.Code, "within the cache window every call must reuse the cached result, not hit the DB")
	}
}

// TestReadinessCheck_OverloadedReason is ADR-142 section 8: while the admission
// readiness reports overloaded, /readyz answers 503 not_ready with reason
// "overloaded", read from memory on every request (not cached with the database
// check); an unreachable database is reported first.
func TestReadinessCheck_OverloadedReason(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)

	fakeNow := time.Now()
	readinessNow = func() time.Time { return fakeNow }
	t.Cleanup(func() { readinessNow = time.Now })

	var overloaded atomic.Bool
	h := ReadinessCheck(core.NewKeyorixCore(store.NewLocalStorage(db)), overloaded.Load)
	get := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		return w
	}

	w := get()
	require.Equal(t, http.StatusOK, w.Code)
	assert.JSONEq(t, `{"status":"ready"}`, w.Body.String())

	overloaded.Store(true) // within the database cache window: still seen at once
	w = get()
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.JSONEq(t, `{"status":"not_ready","reason":"overloaded"}`, w.Body.String())

	overloaded.Store(false)
	w = get()
	require.Equal(t, http.StatusOK, w.Code)

	overloaded.Store(true)
	require.NoError(t, sqlDB.Close())
	fakeNow = fakeNow.Add(2 * readinessCacheTTL)
	w = get()
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.JSONEq(t, `{"status":"not_ready","reason":"database unreachable"}`, w.Body.String())
}

// TestAdmissionOverloaded_OffIsNeverOverloaded: with server.admission off (the
// default) /readyz's overload input is always false; on, it reads the shared
// limiter, which starts ready.
func TestAdmissionOverloaded_OffIsNeverOverloaded(t *testing.T) {
	require.False(t, AdmissionOverloaded(&config.AdmissionConfig{})())
	require.False(t, AdmissionOverloaded(nil)())
	on := &config.AdmissionConfig{Enabled: true, MaxInFlight: 4}
	require.False(t, AdmissionOverloaded(on)())
	require.Same(t, admission.For(on).Readiness(), admission.For(on).Readiness(), "one limiter per config, shared with the middleware")
}
