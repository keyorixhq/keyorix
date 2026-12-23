package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// #5780: a restricting account change (password_reset_required,
// pending_first_login) now CLEARS the account's cache entries
// (ClearTokenCacheIfCached, via core's evictClearNarrowing) instead of writing a
// negative tombstone. The tombstone also stopped a slow-path validation that read
// the still-unrestricted account just before the change from caching it just
// after. These tests drive that interleaving deterministically through
// handleAuthRequest and show the clear stops the stale write too.

// restrictRaceValidator reads the account state at call time (the slow path's
// DB read) and, on the first call, blocks after that read until released.
type restrictRaceValidator struct {
	fakeValidator
	mu      sync.Mutex
	state   string
	calls   int
	entered chan struct{}
	release chan struct{}
}

func newRestrictRaceValidator() *restrictRaceValidator {
	return &restrictRaceValidator{state: core.AccountActive, entered: make(chan struct{}), release: make(chan struct{})}
}

func (v *restrictRaceValidator) setState(s string) {
	v.mu.Lock()
	v.state = s
	v.mu.Unlock()
}

func (v *restrictRaceValidator) read() *models.User {
	v.mu.Lock()
	u := &models.User{ID: 41, Username: "subject", Email: "subject@example.com", IsActive: true, AccountState: v.state}
	v.calls++
	first := v.calls == 1
	v.mu.Unlock()
	if first {
		close(v.entered)
		<-v.release
	}
	return u
}

func (v *restrictRaceValidator) ValidateSessionToken(context.Context, string) (*models.User, []string, error) {
	return v.read(), []string{"admin"}, nil
}

func (v *restrictRaceValidator) ValidatePATToken(context.Context, string) (*models.User, []string, *core.PATRestriction, uint, error) {
	return v.read(), []string{"admin"}, nil, 0, nil
}

func restrictRaceServe(v sessionValidator, token string) int {
	h := authenticationWithValidator(v, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/users", http.NoBody)
	req.RemoteAddr = "10.41.0.1:40000"
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func restrictRaceReset(key string) {
	tokenCacheMu.Lock()
	delete(tokenCache, key)
	delete(clearedAt, key)
	tokenCacheMu.Unlock()
}

func TestRestrictingChange_ClearStopsStaleSlowPathWrite(t *testing.T) {
	for _, tc := range []struct {
		name, token, state string
		intervening        bool // a second request for the same token lands between the clear and the stale write
	}{
		{"session/password-reset", "restrict-race-session-a", core.AccountPasswordResetRequired, false},
		{"session/password-reset/intervening", "restrict-race-session-b", core.AccountPasswordResetRequired, true},
		{"session/pending-first-login", "restrict-race-session-c", core.AccountPendingFirstLogin, true},
		{"pat/password-reset", "kx_pat_restrict-race-a", core.AccountPasswordResetRequired, false},
		{"pat/password-reset/intervening", "kx_pat_restrict-race-b", core.AccountPasswordResetRequired, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ResetTokenAuthFailureLimiterForTest()
			key := tokenKey(tc.token)
			restrictRaceReset(key)
			v := newRestrictRaceValidator()

			// 1. A request starts its slow path and reads the unrestricted account.
			done := make(chan int, 1)
			go func() { done <- restrictRaceServe(v, tc.token) }()
			select {
			case <-v.entered:
			case <-time.After(10 * time.Second):
				t.Fatal("the slow path never reached the validator")
			}
			// 2. The restricting change commits and its post-commit sweep clears the key.
			v.setState(tc.state)
			ClearTokenCacheIfCached(key)
			// 3. Optionally, another request for the same token: it must see a miss
			// (no negative window) and cache the restricted identity it reads.
			if tc.intervening {
				if code := restrictRaceServe(v, tc.token); code != http.StatusOK {
					t.Fatalf("a request after the clear answers %d, want 200 (restricted, not refused)", code)
				}
			}
			// 4. The first request finishes and tries to cache what it read in step 1.
			close(v.release)
			if code := <-done; code != http.StatusOK {
				t.Fatalf("in-flight request answers %d", code)
			}
			// 5. No cached entry may carry the pre-change, unrestricted account.
			e, ok := cacheGet(key)
			if ok && (e.userCtx == nil || !e.userCtx.Restricted) {
				t.Fatalf("cache holds %+v after the restricting change, want no entry or a restricted one", e.userCtx)
			}
			if tc.intervening && !ok {
				t.Fatal("the request after the clear cached nothing")
			}
			if !tc.intervening && ok {
				t.Fatalf("the stale write was cached: %+v", e.userCtx)
			}
		})
	}
}

// TestCacheSetValidated_ClearOnSameTickWins: a validation that began on the
// clear's own clock tick cannot be ordered after it, so its write is dropped
// (the tie used to let it through).
func TestCacheSetValidated_ClearOnSameTickWins(t *testing.T) {
	key := tokenKey("restrict-race-tie")
	restrictRaceReset(key)
	ClearTokenCacheIfCached(key)
	tokenCacheMu.Lock()
	tick := clearedAt[key]
	tokenCacheMu.Unlock()
	cacheSetValidated(key, &UserContext{UserID: 41}, tick, time.Now().Add(validTokenTTL))
	if e, ok := cacheGet(key); ok {
		t.Fatalf("a validation that began on the clear's tick was cached: %+v", e.userCtx)
	}
}

// TestLoginBlockingChange_TombstoneStillRefuses: suspension and session
// revocation keep the tombstone. The in-flight request that read the account
// before the change is served once, as before; every request after it is
// refused, and its stale write is not cached.
func TestLoginBlockingChange_TombstoneStillRefuses(t *testing.T) {
	ResetTokenAuthFailureLimiterForTest()
	token := "restrict-race-suspend"
	key := tokenKey(token)
	restrictRaceReset(key)
	v := newRestrictRaceValidator()
	done := make(chan int, 1)
	go func() { done <- restrictRaceServe(v, token) }()
	<-v.entered
	v.setState(core.AccountSuspended)
	InvalidateTokenCacheByHash(key)
	if code := restrictRaceServe(v, token); code != http.StatusUnauthorized {
		t.Fatalf("a request after the suspension answers %d, want 401", code)
	}
	close(v.release)
	<-done
	if code := restrictRaceServe(v, token); code != http.StatusUnauthorized {
		t.Fatalf("a request after the stale write answers %d, want 401", code)
	}
	if e, ok := cacheGet(key); ok && e.userCtx != nil {
		t.Fatalf("the stale write resurrected the suspended session: %+v", e.userCtx)
	}
}
