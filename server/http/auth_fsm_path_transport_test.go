package http

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/emptypb"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
	keyorixgrpc "github.com/keyorixhq/keyorix/server/grpc"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

// Path-consistency oracle: one credential, one moment, three ways to ask the
// server who it is. The HTTP request served from the auth cache, the HTTP
// request after its cache entry is dropped (storage path), and a gRPC call
// (the gRPC interceptors have no token cache: always storage). They must agree
// on whether the credential authenticates. This file uses only APIs that
// predate the delete-only-if-cached clearer so it also runs on older commits;
// auth_fsm_path_oracle_test.go adds the HTTP storage path and the account
// state transitions that need the clearer wired.

// authPathWorld is a server with both transports over one core.
type authPathWorld struct {
	db      *gorm.DB
	c       *core.KeyorixCore
	router  http.Handler
	conn    *grpc.ClientConn
	adminID uint
	bobID   uint
	bobMail string
}

const authPathBobPassword = "Pq-Pw-3#Vn6$Hs9w"

// newAuthPathWorld builds the world; wire, if set, runs before the router is
// built (the newer test wires the cache clearer there).
func newAuthPathWorld(t *testing.T, wire func(*core.KeyorixCore)) *authPathWorld {
	t.Helper()
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(i18n.ResetForTesting)
	prevLog := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(prevLog) })
	ctx := context.Background()
	db := fuzzworld.OpenSQLite(t, filepath.Join(t.TempDir(), "path.db"), 1)
	fuzzworld.Bootstrap(t, db)
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	c.SetTokenCacheInvalidator(customMiddleware.InvalidateTokenCacheByHash)
	if wire != nil {
		wire(c)
	}
	c.SetBootstrapToken("path-bootstrap-token")
	if _, err := c.BootstrapSystem(ctx, &core.BootstrapRequest{
		Username: "testadmin", Email: "testadmin@example.com", Password: "Pa-Admin-8#Rt2$Kx5m", Token: "path-bootstrap-token",
	}); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	admin, err := c.Storage().GetUserByUsername(ctx, "testadmin")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := c.CreateUser(ctx, &core.CreateUserRequest{Username: "bob", Email: "bob@example.com", Password: authPathBobPassword})
	if err != nil {
		t.Fatalf("bob: %v", err)
	}
	r, err := NewRouter(&config.Config{}, c)
	if err != nil {
		t.Fatalf("router: %v", err)
	}
	conn := dialAuthPathGRPC(t, c)
	// StopLastUsed is newer than this file's oldest target; stop it where it exists.
	if s, ok := any(c).(interface{ StopLastUsed(context.Context) }); ok {
		t.Cleanup(func() { s.StopLastUsed(context.Background()) })
	}
	return &authPathWorld{db: db, c: c, router: r, conn: conn, adminID: admin.ID, bobID: bob.ID, bobMail: bob.Email}
}

// dialAuthPathGRPC serves c over an in-memory gRPC listener and dials it.
func dialAuthPathGRPC(t *testing.T, c *core.KeyorixCore) *grpc.ClientConn {
	t.Helper()
	srv, err := keyorixgrpc.NewServer(&config.Config{}, c)
	if err != nil {
		t.Fatalf("grpc server: %v", err)
	}
	lis := bufconn.Listen(1 << 20)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func (w *authPathWorld) login(t *testing.T) string {
	t.Helper()
	sess, _, err := w.c.Login(context.Background(), &core.LoginRequest{Username: "bob", Password: authPathBobPassword})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	return sess.SessionToken
}

// Authentication-level answers. A refusal for any other reason (no
// permission, setup gate) is "authenticated": the paths may differ in what
// the operation allows, not in who the caller is.
const (
	authPathAuthenticated   = "authenticated"
	authPathUnauthenticated = "unauthenticated"
)

func (w *authPathWorld) httpAuth(token string) string { return authPathHTTP(w.router, token) }

func (w *authPathWorld) grpcAuth(t *testing.T, token string) string {
	return authPathGRPC(t, w.conn, token)
}

// authPathHTTP asks over HTTP (GET /api/v1/users), through the auth cache.
func authPathHTTP(router http.Handler, token string) string {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/users", http.NoBody)
	req.RemoteAddr = "10.9.0.1:40000"
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code == http.StatusUnauthorized {
		return authPathUnauthenticated
	}
	return authPathAuthenticated
}

// authPathGRPC asks over gRPC (UserService/ListUsers, the counterpart of GET
// /api/v1/users), which has no token cache.
func authPathGRPC(t *testing.T, conn *grpc.ClientConn, token string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	err := conn.Invoke(ctx, "/keyorix.v1.UserService/ListUsers", &emptypb.Empty{}, &emptypb.Empty{})
	switch status.Code(err) {
	case codes.Unauthenticated:
		return authPathUnauthenticated
	case codes.Unavailable, codes.DeadlineExceeded, codes.Unimplemented:
		t.Fatalf("grpc transport: %v", err)
	}
	return authPathAuthenticated
}

// authPathTolerance is the one documented reason the paths may disagree.
type authPathTolerance struct {
	name   string
	reason string
	// applies reports whether the observation is inside it: the last account
	// event restricted the account, and only the cache path refuses.
	applies func(lastEvent string, paths map[string]string) bool
}

const authPathEventRestrict = "restrict"

// authPathTombstoneWindow: a restricting account change writes a negative
// auth-cache entry for the account's sessions (invalidTokenTTL, 10 s of real
// time). Until it expires the cache path answers unauthenticated while the
// storage path authenticates the session as restricted. The window ends on
// its own; a test cannot leave it without sleeping, so the oracle tolerates it
// and TestAuthFSM_KnownOpen_RestrictedSessionCacheWindow pins it (#5780).
var authPathTombstoneWindow = authPathTolerance{
	name:   "restricting-change negative cache window",
	reason: "negative auth-cache entry after a restricting account change, up to invalidTokenTTL (10 s)",
	applies: func(lastEvent string, paths map[string]string) bool {
		if lastEvent != authPathEventRestrict || paths["http-cache"] != authPathUnauthenticated {
			return false
		}
		for p, v := range paths {
			if p != "http-cache" && v != authPathAuthenticated {
				return false
			}
		}
		return true
	},
}

// authPathCheck returns "" when every path agrees, the tolerance's name when
// the disagreement is the tolerated one, or a description of the disagreement.
func authPathCheck(lastEvent string, paths map[string]string) (disagreement, tolerated string) {
	first := ""
	for _, v := range paths {
		if first == "" {
			first = v
		} else if v != first {
			if authPathTombstoneWindow.applies(lastEvent, paths) {
				return "", authPathTombstoneWindow.name
			}
			return fmtPaths(paths), ""
		}
	}
	return "", ""
}

func fmtPaths(paths map[string]string) string {
	s := ""
	for _, p := range []string{"http-cache", "http-storage", "grpc"} {
		if v, ok := paths[p]; ok {
			s += p + "=" + v + " "
		}
	}
	return s
}

// TestAuthFSM_PathHTTPCacheAgreesWithGRPC covers the credential-lifecycle
// events that must not leave a stale answer in the HTTP auth cache: a role
// grant and removal before and after the session's first use, and a
// suspension. None ends on a restricting change, so no tolerance applies.
func TestAuthFSM_PathHTTPCacheAgreesWithGRPC(t *testing.T) {
	ctx := context.Background()
	roleChurn := func(t *testing.T, w *authPathWorld) {
		var name string
		if err := w.db.Raw("SELECT name FROM roles ORDER BY id LIMIT 1").Scan(&name).Error; err != nil || name == "" {
			t.Fatalf("no role to grant: %v", err)
		}
		if err := w.c.AssignRoleToUser(ctx, w.bobMail, name); err != nil {
			t.Fatalf("grant %s: %v", name, err)
		}
		role, err := w.c.Storage().GetRoleByName(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.c.RemoveUserRole(ctx, w.adminID, w.bobID, role.ID, core.Scope{}); err != nil {
			t.Fatalf("remove %s: %v", name, err)
		}
	}
	cases := []struct {
		name  string
		warm  bool // the session was used (cached) before the event
		event func(t *testing.T, w *authPathWorld)
		want  string
	}{
		{"fresh session", false, nil, authPathAuthenticated},
		{"role grant and removal before first use", false, roleChurn, authPathAuthenticated},
		{"role grant and removal after use", true, roleChurn, authPathAuthenticated},
		{"suspended after use", true, func(t *testing.T, w *authPathWorld) {
			if err := w.c.SuspendUser(ctx, w.adminID, w.bobID); err != nil {
				t.Fatal(err)
			}
		}, authPathUnauthenticated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newAuthPathWorld(t, nil)
			token := w.login(t)
			if tc.warm {
				if got := w.httpAuth(token); got != authPathAuthenticated {
					t.Fatalf("premise: new session answers %s", got)
				}
			}
			if tc.event != nil {
				tc.event(t, w)
			}
			paths := map[string]string{"http-cache": w.httpAuth(token), "grpc": w.grpcAuth(t, token)}
			if d, tol := authPathCheck("", paths); d != "" || tol != "" {
				t.Fatalf("transports disagree on the same session: %s%s", d, tol)
			}
			if paths["grpc"] != tc.want {
				t.Fatalf("both transports answer %s, want %s", paths["grpc"], tc.want)
			}
		})
	}
}
