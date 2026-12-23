package middleware

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
)

// #5908: ReissueOneTimePassword deletes every session (tombstoned) and leaves the
// PATs valid as restricted credentials (cleared, evictClearNarrowing). This is
// TestRestrictingChange_ClearStopsStaleSlowPathWrite's interleaving driven through
// the real core and storage: a request reads the unrestricted account on its slow
// path, the reissue commits, and the request then tries to cache what it read. The
// deleted session must stay refused at every point, the PAT must authenticate as a
// restricted credential (not 401), and no unrestricted entry may be cached.

// reissueRaceValidator is the real core; its first session or PAT validation
// blocks after the storage read until released.
type reissueRaceValidator struct {
	*core.KeyorixCore
	paused  atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func (v *reissueRaceValidator) pause() {
	if v.paused.CompareAndSwap(false, true) {
		close(v.entered)
		<-v.release
	}
}

func (v *reissueRaceValidator) ValidateSessionToken(ctx context.Context, token string) (*models.User, []string, error) {
	u, r, err := v.KeyorixCore.ValidateSessionToken(ctx, token)
	v.pause()
	return u, r, err
}

func (v *reissueRaceValidator) ValidatePATToken(ctx context.Context, token string) (*models.User, []string, *core.PATRestriction, uint, error) {
	u, r, p, id, err := v.KeyorixCore.ValidatePATToken(ctx, token)
	v.pause()
	return u, r, p, id, err
}

func reissueRaceServe(v sessionValidator, c *core.KeyorixCore, token string) int {
	h := authenticationWithValidator(v, c)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/users", http.NoBody)
	req.RemoteAddr = "10.42.0.1:40000"
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func TestReissueOneTimePassword_StaleSlowPathWrite(t *testing.T) {
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(i18n.ResetForTesting)
	prevLog := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(prevLog) })
	for _, tc := range []struct {
		kind        string
		intervening bool // a second request lands between the reissue and the stale write
	}{
		{"session", false}, {"session", true}, {"pat", false}, {"pat", true},
	} {
		name := tc.kind
		if tc.intervening {
			name += "/intervening"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			ResetTokenAuthFailureLimiterForTest()
			db := fuzzworld.OpenSQLite(t, filepath.Join(t.TempDir(), "reissue.db"), 1)
			fuzzworld.Bootstrap(t, db)
			c := core.NewKeyorixCore(store.NewLocalStorage(db))
			t.Cleanup(func() { c.StopLastUsed(context.Background()) })
			c.SetTokenCacheInvalidator(InvalidateTokenCacheByHash)
			c.SetTokenCacheClearer(ClearTokenCacheIfCached)
			c.SetUserTokenCacheEvictor(InvalidateUserTokenCache)
			c.SetBootstrapToken("reissue-race-bootstrap")
			if _, err := c.BootstrapSystem(ctx, &core.BootstrapRequest{
				Username: "raceadmin", Email: "raceadmin@example.com", Password: "Pa-Admin-8#Rt2$Kx5m", Token: "reissue-race-bootstrap",
			}); err != nil {
				t.Fatalf("bootstrap: %v", err)
			}
			admin, err := c.Storage().GetUserByUsername(ctx, "raceadmin")
			if err != nil {
				t.Fatal(err)
			}
			const pw = "Pq-Pw-3#Vn6$Hs9w"
			bob, err := c.CreateUser(ctx, &core.CreateUserRequest{Username: "racebob", Email: "racebob@example.com", Password: pw})
			if err != nil {
				t.Fatal(err)
			}
			var token string
			if tc.kind == "session" {
				sess, _, lerr := c.Login(ctx, &core.LoginRequest{Username: "racebob", Password: pw})
				if lerr != nil {
					t.Fatal(lerr)
				}
				token = sess.SessionToken
			} else {
				res, perr := c.CreateOwnPAT(ctx, bob.ID, "race", nil, nil, 0, 0, nil)
				if perr != nil {
					t.Fatal(perr)
				}
				token = res.PlainToken
			}
			key := tokenKey(token)
			restrictRaceReset(key)
			v := &reissueRaceValidator{KeyorixCore: c, entered: make(chan struct{}), release: make(chan struct{})}

			// 1. A request reads the unrestricted account on its slow path.
			done := make(chan int, 1)
			go func() { done <- reissueRaceServe(v, c, token) }()
			select {
			case <-v.entered:
			case <-time.After(10 * time.Second):
				t.Fatal("the slow path never reached the validator")
			}
			// 2. The reissue commits and sweeps the cache.
			if _, err := c.ReissueOneTimePassword(ctx, admin.ID, bob.ID); err != nil {
				t.Fatalf("reissue: %v", err)
			}
			// want is the answer for every request after the reissue.
			want := http.StatusOK // the PAT: a restricted credential
			if tc.kind == "session" {
				want = http.StatusUnauthorized // deleted
			}
			if tc.intervening {
				if code := reissueRaceServe(v, c, token); code != want {
					t.Fatalf("a request after the reissue answers %d, want %d", code, want)
				}
			}
			// 3. The first request finishes and tries to cache what it read in step 1.
			close(v.release)
			<-done
			// 4. No cached entry carries the pre-reissue, unrestricted account.
			if e, ok := cacheGet(key); ok && e.userCtx != nil && !e.userCtx.Restricted {
				t.Fatalf("cache holds an unrestricted entry after the reissue: %+v", e.userCtx)
			}
			// 5. Cached and storage paths both give want.
			cached := reissueRaceServe(v, c, token)
			ClearTokenCacheIfCached(key)
			stored := reissueRaceServe(v, c, token)
			if cached != want || stored != want {
				t.Fatalf("after the reissue: cached path %d, storage path %d, want %d", cached, stored, want)
			}
			if e, ok := cacheGet(key); ok && e.userCtx != nil && !e.userCtx.Restricted {
				t.Fatalf("storage path cached an unrestricted entry: %+v", e.userCtx)
			}
		})
	}
}
