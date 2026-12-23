package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

// TestAuthFSM_PathConsistencyAcrossReplicas (#5780): a warm credential (cached
// by this process) is asked three ways after an account or credential change
// made either by this process ("one replica", its post-commit cache sweep
// reaches this cache) or by another replica ("two replicas": a second core on
// an independent database connection with no cache wiring, so nothing evicts
// this process's entry). The cached HTTP answer must be the very status the
// storage HTTP path gives, and both must agree with gRPC on authentication.
// A suspended account or a revoked credential is refused on every path, and so
// is a session a one-time-password reissue deleted, while the reissued
// account's PAT stays a restricted credential on every path (#5908).
func TestAuthFSM_PathConsistencyAcrossReplicas(t *testing.T) {
	ctx := context.Background()
	type change struct {
		name  string
		apply func(t *testing.T, actor *core.KeyorixCore, w *authPathWorld, cred authPathCred)
		want  string // "" = by kind: a session is unauthenticated, a PAT authenticated
	}
	changes := []change{
		// #5908: every session is deleted (refused everywhere), the PATs stay valid as
		// restricted credentials (authenticated, gated reads 403).
		{"reissue-otp", func(t *testing.T, a *core.KeyorixCore, w *authPathWorld, _ authPathCred) {
			if _, err := a.ReissueOneTimePassword(ctx, w.adminID, w.bobID); err != nil {
				t.Fatal(err)
			}
		}, ""},
		{"require-password-reset", func(t *testing.T, a *core.KeyorixCore, w *authPathWorld, _ authPathCred) {
			if err := a.RequirePasswordReset(ctx, w.adminID, w.bobID); err != nil {
				t.Fatal(err)
			}
		}, authPathAuthenticated},
		{"suspend", func(t *testing.T, a *core.KeyorixCore, w *authPathWorld, _ authPathCred) {
			if err := a.SuspendUser(ctx, w.adminID, w.bobID); err != nil {
				t.Fatal(err)
			}
		}, authPathUnauthenticated},
		{"require-password-reset,suspend", func(t *testing.T, a *core.KeyorixCore, w *authPathWorld, _ authPathCred) {
			if err := a.RequirePasswordReset(ctx, w.adminID, w.bobID); err != nil {
				t.Fatal(err)
			}
			if err := a.SuspendUser(ctx, w.adminID, w.bobID); err != nil {
				t.Fatal(err)
			}
		}, authPathUnauthenticated},
		{"revoke-credential", func(t *testing.T, a *core.KeyorixCore, w *authPathWorld, cred authPathCred) {
			var err error
			if cred.patID != 0 {
				_, err = a.RevokeOwnPAT(ctx, w.bobID, cred.patID)
			} else {
				err = a.Logout(ctx, cred.token)
			}
			if err != nil {
				t.Fatal(err)
			}
		}, authPathUnauthenticated},
		{"role-removal", func(t *testing.T, a *core.KeyorixCore, w *authPathWorld, _ authPathCred) {
			role, err := a.Storage().GetRoleByName(ctx, w.bobRole)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.RemoveUserRole(ctx, w.adminID, w.bobID, role.ID, core.Scope{}); err != nil {
				t.Fatal(err)
			}
		}, authPathAuthenticated},
	}
	for _, replicas := range []string{"one-replica", "two-replicas"} {
		for _, kind := range []string{"session", "pat"} {
			for _, ch := range changes {
				t.Run(replicas+"/"+kind+"/"+ch.name, func(t *testing.T) {
					w := newAuthPathWorld(t, func(c *core.KeyorixCore) {
						c.SetTokenCacheClearer(customMiddleware.ClearTokenCacheIfCached)
					})
					customMiddleware.ResetTokenAuthFailureLimiterForTest()
					w.grantBobRole(t)
					cred := w.cred(t, kind)
					if got := authPathHTTPStatus(w.router, cred.token); got != http.StatusOK {
						t.Fatalf("premise: the warm-up request answers %d, want 200", got)
					}
					actor := w.c
					if replicas == "two-replicas" {
						actor = w.otherReplica(t)
					}
					ch.apply(t, actor, w, cred)
					cached := authPathHTTPStatus(w.router, cred.token)
					customMiddleware.ClearTokenCacheForToken(cred.token)
					stored := authPathHTTPStatus(w.router, cred.token)
					grpcAns := w.grpcAuth(t, cred.token)
					t.Logf("cached HTTP %d, storage HTTP %d, gRPC %s", cached, stored, grpcAns)
					if cached != stored {
						t.Fatalf("cached HTTP path answers %d, storage HTTP path %d", cached, stored)
					}
					want := ch.want
					if want == "" {
						want = authPathAuthenticated
						if kind == "session" {
							want = authPathUnauthenticated
						}
					}
					if got := authPathClass(stored); got != grpcAns || got != want {
						t.Fatalf("HTTP answers %d (%s), gRPC %s, want %s", stored, got, grpcAns, want)
					}
				})
			}
		}
	}
}

type authPathCred struct {
	token string
	patID uint
}

func (w *authPathWorld) cred(t *testing.T, kind string) authPathCred {
	t.Helper()
	if kind == "session" {
		return authPathCred{token: w.login(t)}
	}
	res, err := w.c.CreateOwnPAT(context.Background(), w.bobID, "replica", nil, nil, 0, 0, nil)
	if err != nil {
		t.Fatalf("create PAT: %v", err)
	}
	return authPathCred{token: res.PlainToken, patID: res.Token.ID}
}

// grantBobRole gives bob the first role, so GET /api/v1/users answers 200
// while he is unrestricted and is refused otherwise.
func (w *authPathWorld) grantBobRole(t *testing.T) {
	t.Helper()
	if err := w.db.Raw("SELECT name FROM roles ORDER BY id LIMIT 1").Scan(&w.bobRole).Error; err != nil || w.bobRole == "" {
		t.Fatalf("no role to grant: %v", err)
	}
	if err := w.c.AssignRoleToUser(context.Background(), w.bobMail, w.bobRole); err != nil {
		t.Fatalf("grant %s: %v", w.bobRole, err)
	}
}

// otherReplica opens a second core on its own connection to the same
// database file, with no auth-cache wiring: its sweeps reach its own
// process's cache, never this one.
func (w *authPathWorld) otherReplica(t *testing.T) *core.KeyorixCore {
	t.Helper()
	var rows []struct {
		Name string
		File string
	}
	if err := w.db.Raw("PRAGMA database_list").Scan(&rows).Error; err != nil {
		t.Fatal(err)
	}
	file := ""
	for _, r := range rows {
		if r.Name == "main" {
			file = r.File
		}
	}
	if file == "" {
		t.Fatal("the world database has no file a second connection can open")
	}
	db := fuzzworld.OpenSQLite(t, file, 1)
	t.Cleanup(func() {
		if s, err := db.DB(); err == nil {
			_ = s.Close()
		}
	})
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	if s, ok := any(c).(interface{ StopLastUsed(context.Context) }); ok {
		t.Cleanup(func() { s.StopLastUsed(context.Background()) })
	}
	return c
}

// authPathHTTPStatus is authPathHTTP's exact status.
func authPathHTTPStatus(router http.Handler, token string) int {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/users", http.NoBody)
	req.RemoteAddr = "10.9.0.1:40000"
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec.Code
}

func authPathClass(status int) string {
	if status == http.StatusUnauthorized {
		return authPathUnauthenticated
	}
	return authPathAuthenticated
}
