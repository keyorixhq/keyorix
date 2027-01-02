package http

// grpc_rest_authz_parity_fuzz_test.go — FuzzGRPCRESTSecretReadAuthzParity.
//
// A DIFFERENTIAL authz fuzzer across transports. keyorix serves the same product
// over REST (server/http, NewRouter) and gRPC (server/grpc, NewServer) — both
// delegating to one KeyorixCore. The business logic can't diverge; what can is the
// per-surface AUTHZ wiring (each transport re-installs the PAT restriction, the
// session tag, and resolves its own (permission, scope) before calling core). The
// gRPC auth interceptor is littered with "parity with HTTP" / "not bypassable by
// switching transport" — a hand-maintained invariant across two code paths. This
// target makes that invariant machine-checked.
//
// For one fuzzed grant configuration + principal + target secret, it reads the SAME
// secret over BOTH transports with the SAME credential and asserts:
//
//   - DECISION PARITY: REST allowed == gRPC allowed. A mismatch is a
//     transport-dependent authorization decision — an auth bypass on the more
//     permissive surface.
//   - VALUE PARITY: when both allow, both return exactly the secret's plaintext.
//
// The oracle is sound: the two transports are each other's oracle (no shadow model,
// no "must accept"). The only care needed is (a) giving both surfaces genuinely
// identical inputs — same token bytes, same secret (REST by ref, gRPC by the same
// secret's id) — and (b) flushing the REST auth cache after every grant/revoke so a
// 30s-stale REST decision can't masquerade as a divergence (gRPC has no auth cache).
//
// Both surfaces are the REAL production wiring (NewRouter / NewServer) over one
// shared in-memory core — CI-runnable, no external deps. Novel fuzzer #4, Phase 1
// (secret read). See claude/2026-09-17-spec-grpc-rest-authz-parity-differential.md.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
	keyorixgrpc "github.com/keyorixhq/keyorix/server/grpc"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

type parityPrincipal struct {
	id    uint
	token string // "" if no session could be obtained (treated as no-token)
}

type paritySecret struct {
	ref, val string
	id       uint
	projID   uint
}

// parityCreateSeq gives every create-parity attempt a process-unique name so the two
// transports never collide and a soak never re-uses a name. atomic: fuzz workers run parallel.
var parityCreateSeq atomic.Int64

// parityMutSeq does the same for the update/delete-parity throwaway targets: each attempt
// gets two brand-new admin-owned secrets (one per surface) with process-unique names.
var parityMutSeq atomic.Int64

// parityStateSeq names the throwaway user each account-state-gate probe mints fresh (one
// per invocation, so parallel fuzz workers never suspend/reactivate a shared user).
var parityStateSeq atomic.Int64

// parityStatePassword is the login password for those throwaway users.
const parityStatePassword = "Xk7#Qp2$Rn5@Wv9!"

// parityRESTDecision classifies an HTTP status into a clean authz DECISION or a THIRD
// outcome: any 2xx is "allow", 401/403 is "deny", everything else (validation, not-found,
// rate-limit, internal) is "other". A third outcome is NOT an authorization decision and
// can legitimately differ across transports, so callers skip parity on it — that is what
// keeps every decision-parity oracle in this file sound (no false positive).
func parityRESTDecision(code int) string {
	switch {
	case code >= 200 && code < 300:
		return "allow"
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return "deny"
	default:
		return "other"
	}
}

// parityGRPCDecision is the gRPC-side twin: nil error is "allow"; Unauthenticated/
// PermissionDenied is "deny"; any other code (e.g. the invalid-token limiter's
// ResourceExhausted, InvalidArgument, NotFound, Internal) is "other".
func parityGRPCDecision(err error) string {
	switch {
	case err == nil:
		return "allow"
	case status.Code(err) == codes.Unauthenticated || status.Code(err) == codes.PermissionDenied:
		return "deny"
	default:
		return "other"
	}
}

type parityWorld struct {
	router     http.Handler
	grpc       pb.SecretServiceClient
	roles      pb.RoleServiceClient // RoleService, for the user-role assign/remove authz-parity check
	db         *gorm.DB
	c          *core.KeyorixCore
	readerRole uint
	writerRole uint // carries secrets.write, for the create/update-authz parity check
	assignRole uint // an EMPTY grantable role, for the user-role assign/remove authz-parity check
	adminTok   string
	adminID    uint // owner of the throwaway update/delete targets; also the grant actor in anchors
	projAID    uint
	projBID    uint
	envAID     uint
	envBID     uint
	// granteeRestID / granteeGrpcID are throwaway users the assign/remove parity grants onto —
	// one per surface so the two transports never fight over the same (user,role,scope) row.
	granteeRestID uint
	granteeGrpcID uint
	secA, secB    paritySecret
	principals    []parityPrincipal
}

func buildParityWorld(f testing.TB) *parityWorld {
	f.Helper()
	if err := i18n.InitializeForTesting(); err != nil {
		f.Fatalf("i18n: %v", err)
	}
	// sqlitetest caps the pool to one connection (services write audit/access rows in detached goroutines).
	db := sqlitetest.OpenWithConfig(f, "kxtest_", &gorm.Config{Logger: logger.Discard})
	if err := db.AutoMigrate(models.AllTestModels()...); err != nil {
		f.Fatalf("migrate: %v", err)
	}
	for _, ix := range []string{
		"CREATE UNIQUE INDEX IF NOT EXISTS uniq_project_memberships_active ON project_memberships (project_id, user_id) WHERE state <> 'revoked'",
		"CREATE UNIQUE INDEX IF NOT EXISTS uniq_users_email_active ON users (LOWER(email)) WHERE deleted_at IS NULL AND email <> ''",
	} {
		_ = db.Exec(ix).Error
	}

	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	// NOTE: we deliberately do NOT wire SetTokenCacheInvalidator here. The account-state gate
	// probe relies on a suspension propagating to the REST surface — and it does so WITHOUT
	// the proactive evictor, because the REST fast path re-checks account state on every
	// session cache hit (serveAuthCacheHit → AccountStillUsable, the #146 hardening): a
	// suspended user's cached identity is denied and evicted on its very next request. Wiring
	// the proactive evictor would additionally write negative tombstones into the process-wide
	// middleware token cache mid-run, perturbing the sibling read/create/mutate/assign probes
	// that share that cache — an unnecessary, flake-inducing side effect for an invariant the
	// fast-path re-check already guarantees. gRPC has no such cache and re-validates every call.
	ls := store.NewLocalStorage(db)
	ctx := context.Background()

	c.SetBootstrapToken("test-bootstrap-token")
	if _, err := c.BootstrapSystem(ctx, &core.BootstrapRequest{
		Username: "testadmin", Email: "testadmin@example.com",
		Password: "TestPassword123!", Token: "test-bootstrap-token",
	}); err != nil {
		f.Logf("bootstrap: %v (may already be initialised)", err)
	}
	adminSess, _, err := c.Login(ctx, &core.LoginRequest{Username: "testadmin", Password: "TestPassword123!"})
	if err != nil {
		f.Fatalf("admin login: %v", err)
	}
	admin, err := ls.GetUserByUsername(ctx, "testadmin")
	if err != nil || admin == nil {
		f.Fatalf("admin lookup: %v", err)
	}

	pA, err := ls.CreateProject(ctx, &models.Project{Name: "proja"})
	if err != nil {
		f.Fatalf("projA: %v", err)
	}
	eA, err := ls.CreateEnvironment(ctx, &models.Environment{Name: "prod", ProjectID: pA.ID})
	if err != nil {
		f.Fatalf("envA: %v", err)
	}
	pB, err := ls.CreateProject(ctx, &models.Project{Name: "projb"})
	if err != nil {
		f.Fatalf("projB: %v", err)
	}
	eB, err := ls.CreateEnvironment(ctx, &models.Environment{Name: "prod", ProjectID: pB.ID})
	if err != nil {
		f.Fatalf("envB: %v", err)
	}

	var perm models.Permission
	if e := db.Where("name = ?", "secrets.read").First(&perm).Error; e != nil {
		perm = models.Permission{Name: "secrets.read", Resource: "secrets", Action: "read"}
		if e2 := db.Create(&perm).Error; e2 != nil {
			f.Fatalf("seed permission: %v", e2)
		}
	}
	role := models.Role{Name: "parity-reader", NameFolded: "parity-reader"}
	if e := db.Create(&role).Error; e != nil {
		f.Fatalf("seed role: %v", e)
	}
	if e := db.Create(&models.RolePermission{RoleID: role.ID, PermissionID: perm.ID}).Error; e != nil {
		f.Fatalf("seed role-permission: %v", e)
	}

	// writer role carrying secrets.write, for the create-authz parity check.
	var writePerm models.Permission
	if e := db.Where("name = ?", "secrets.write").First(&writePerm).Error; e != nil {
		writePerm = models.Permission{Name: "secrets.write", Resource: "secrets", Action: "write"}
		if e2 := db.Create(&writePerm).Error; e2 != nil {
			f.Fatalf("seed write permission: %v", e2)
		}
	}
	writeRole := models.Role{Name: "parity-writer", NameFolded: "parity-writer"}
	if e := db.Create(&writeRole).Error; e != nil {
		f.Fatalf("seed write role: %v", e)
	}
	if e := db.Create(&models.RolePermission{RoleID: writeRole.ID, PermissionID: writePerm.ID}).Error; e != nil {
		f.Fatalf("seed write role-permission: %v", e)
	}

	// assignRole is an EMPTY role (no permissions), the target of the user-role
	// assign/remove parity probe. Empty on purpose: granting it escalates nothing, so the
	// granter-holds-the-role's-permissions guard (core) trivially passes and the ONLY gate
	// that can deny is roles.assign at the target scope — exactly the cross-transport
	// invariant under test (hardened in #342: REST /user-roles and gRPC RoleService both
	// authorize roles.assign at the body/request's target scope, not a flat global union).
	assignRole := models.Role{Name: "parity-assignable", NameFolded: "parity-assignable"}
	if e := db.Create(&assignRole).Error; e != nil {
		f.Fatalf("seed assignable role: %v", e)
	}
	mkGrantee := func(uname, email string) uint {
		u, err := c.CreateUser(ctx, &core.CreateUserRequest{Username: uname, Email: email, Password: "Xk7#Qp2$Rn5@Wv9!"})
		if err != nil || u == nil {
			f.Fatalf("create grantee %s: %v", uname, err)
		}
		return u.ID
	}
	granteeRestID := mkGrantee("parity-grantee-rest", "pgr@x.io")
	granteeGrpcID := mkGrantee("parity-grantee-grpc", "pgg@x.io")

	sA, err := c.CreateSecret(ctx, &core.CreateSecretRequest{
		Name: "sa", Value: []byte("VALUE-A-9f3c1"), ProjectID: pA.ID, EnvironmentID: eA.ID,
		Type: "password", CreatedBy: "testadmin", OwnerID: admin.ID,
	})
	if err != nil || sA == nil {
		f.Fatalf("secretA: %v", err)
	}
	sB, err := c.CreateSecret(ctx, &core.CreateSecretRequest{
		Name: "sb", Value: []byte("VALUE-B-6b28e"), ProjectID: pB.ID, EnvironmentID: eB.ID,
		Type: "password", CreatedBy: "testadmin", OwnerID: admin.ID,
	})
	if err != nil || sB == nil {
		f.Fatalf("secretB: %v", err)
	}

	mkPrincipal := func(uname, email string) parityPrincipal {
		u, err := c.CreateUser(ctx, &core.CreateUserRequest{Username: uname, Email: email, Password: "Xk7#Qp2$Rn5@Wv9!"})
		if err != nil || u == nil {
			f.Fatalf("create user %s: %v", uname, err)
		}
		tok := ""
		if sess, _, lerr := c.Login(ctx, &core.LoginRequest{Username: uname, Password: "Xk7#Qp2$Rn5@Wv9!"}); lerr == nil && sess != nil {
			tok = sess.SessionToken
		} else {
			f.Logf("principal %s could not obtain a session (%v)", uname, lerr)
		}
		return parityPrincipal{id: u.ID, token: tok}
	}
	principals := []parityPrincipal{
		mkPrincipal("readera", "readera@x.io"),
		mkPrincipal("readerb", "readerb@x.io"),
		mkPrincipal("outsider", "outsider@x.io"),
	}

	// REST surface: the real chi router.
	r, err := NewRouter(&config.Config{}, c)
	if err != nil {
		f.Fatalf("router: %v", err)
	}

	// gRPC surface: the real server (all services + real auth interceptor) on bufconn.
	srv, err := keyorixgrpc.NewServer(&config.Config{}, c)
	if err != nil {
		f.Fatalf("grpc server: %v", err)
	}
	lis := bufconn.Listen(1 << 20)
	go func() { _ = srv.Serve(lis) }()
	f.Cleanup(srv.Stop)
	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		f.Fatalf("grpc dial: %v", err)
	}
	f.Cleanup(func() { _ = conn.Close() })

	f.Cleanup(func() { quiesceFuzzCore(c) })

	return &parityWorld{
		router: r, grpc: pb.NewSecretServiceClient(conn), roles: pb.NewRoleServiceClient(conn), db: db, c: c,
		readerRole: role.ID, writerRole: writeRole.ID, assignRole: assignRole.ID,
		adminTok: adminSess.SessionToken, adminID: admin.ID,
		projAID: pA.ID, projBID: pB.ID, envAID: eA.ID, envBID: eB.ID,
		granteeRestID: granteeRestID, granteeGrpcID: granteeGrpcID,
		secA:       paritySecret{ref: "proja/prod/sa", val: "VALUE-A-9f3c1", id: sA.ID, projID: pA.ID},
		secB:       paritySecret{ref: "projb/prod/sb", val: "VALUE-B-6b28e", id: sB.ID, projID: pB.ID},
		principals: principals,
	}
}

// parityRebuildEvery bounds the world's carryover. The oracles need no history:
// user_roles are reset per input and every probe makes its own rows. What
// carries over is append-only rows (audit_events +34, secret_access_logs +28,
// secret_versions +20 per input), and every audit write and reveal gets slower
// with them: one world ran 1.42x a fresh one after 1500 inputs, about 0.04 ms
// more per input of age. A rebuild (bootstrap, five users, three logins, two
// secrets, both servers, then closing the old world) costs about 125 ms, near
// one input. K=50 spends about 2.5 ms per input on rebuilds, keeps the oldest
// world within about 2 ms of a fresh one, and bounds how far back an input's
// verdict can reach. FUZZ-DECAY-1.
const parityRebuildEvery = 50

func FuzzGRPCRESTSecretReadAuthzParity(f *testing.F) {
	worlds := &rebuiltWorld[*parityWorld]{every: parityRebuildEvery, build: buildParityWorld}
	worlds.get(f) // build up front, so a broken world fails before fuzzing
	worlds.used = 0
	f.Cleanup(func() { worlds.close(f) })
	f.Cleanup(i18n.ResetForTesting)

	f.Add([]byte{0, 0, 0, 2, 0, 3, 2, 2, 3})
	f.Add([]byte{0, 1, 1, 2, 1, 3})
	f.Add([]byte{3, 0, 0, 4, 3, 0}) // grant-write p0@projA, then create as p0 -> both allow
	f.Add([]byte{4, 3, 0})          // create as ungranted p0 -> both deny
	f.Add([]byte{5, 2, 0})          // update as admin -> both allow
	f.Add([]byte{5, 0, 0})          // update as no-token -> both deny
	f.Add([]byte{6, 2, 0})          // delete as admin -> both allow
	f.Add([]byte{7, 2, 0})          // role-assign as admin -> both allow
	f.Add([]byte{7, 3, 0})          // role-assign as principal (no roles.assign) -> both deny
	f.Add([]byte{0, 0, 0, 5, 3, 0}) // read-only grant p0@projA, then update as p0 -> both deny
	f.Add([]byte{0, 0, 0, 6, 3, 0}) // read-only grant p0@projA, then delete as p0 -> both deny
	f.Add([]byte{0, 0, 0, 4, 3, 0}) // read-only grant p0@projA, then create as p0 -> both deny
	f.Add([]byte{0, 0, 0, 7, 3, 0}) // read-only grant p0@projA, then role-assign as p0 -> both deny
	f.Add([]byte{2})                // triggers the account-state gate probe (program[0]%4==2)
	// More wrong-token reads than the failed-token budget allows, then a valid
	// token's read: the valid token must not be refused on gRPC for the wrong
	// tokens earlier reads of the same input sent.
	f.Add(parityBudgetSpendingProgram())
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, program []byte) {
		ctx := context.Background()
		w := worlds.get(t)

		// Every request here comes from one address. Wrong tokens spend the
		// failed-token budget, which is asked before the lookup, so a spent budget
		// would refuse a valid token on gRPC (no auth cache) while REST serves it
		// from its identity cache: a false parity divergence, not an authz one.
		// One input can hold more wrong-token reads than the budget allows, so
		// readParity resets it again before every read; this reset covers the
		// write probes, which skip a ResourceExhausted outcome anyway.
		resetTokenAuthFailureBudgets()

		// Per-iteration reset: drop fuzz-principal grants. No token-cache flush — the
		// middleware's positive cache holds only the authenticated IDENTITY (which never
		// changes); the per-request permission check re-reads grants from the DB, so a
		// grant/revoke is seen immediately on both surfaces. (InvalidateTokenCache writes a
		// negative TOMBSTONE that would make REST deny a still-valid token — a false
		// divergence from gRPC, which has no auth cache.)
		//
		// This oracle compares REST with gRPC and keeps no model, so a grant left by a
		// lost reset cannot read as a bypass here; the reset is still checked so an
		// input never runs from a state it did not start in (INVALID RUN).
		resetFuzzGrants(t, w.db, w.principals[0].id, w.principals[1].id, w.principals[2].id)

		projFor := func(sel int) uint {
			if sel%2 == 1 {
				return w.projBID
			}
			return w.projAID
		}
		grant := func(pi, proj int) {
			p := w.principals[pi%len(w.principals)]
			_ = w.c.AssignUserRole(ctx, 0, p.id, w.readerRole, core.Scope{ProjectID: projFor(proj)}, false)
		}
		revoke := func(pi, proj int) {
			p := w.principals[pi%len(w.principals)]
			_ = w.c.RemoveUserRole(ctx, 0, p.id, w.readerRole, core.Scope{ProjectID: projFor(proj)})
		}
		envFor := func(sel int) uint {
			if sel%2 == 1 {
				return w.envBID
			}
			return w.envAID
		}
		grantWrite := func(pi, proj int) {
			p := w.principals[pi%len(w.principals)]
			_ = w.c.AssignUserRole(ctx, 0, p.id, w.writerRole, core.Scope{ProjectID: projFor(proj)}, false)
		}

		// restRead returns (allowed, value). allowed == the reveal endpoint returned the value.
		restRead := func(token, ref string) (bool, string) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/secrets/value?ref="+ref, nil)
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			rec := httptest.NewRecorder()
			w.router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				return false, ""
			}
			var resp struct {
				Data struct {
					Value string `json:"value"`
				} `json:"data"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &resp)
			return true, resp.Data.Value
		}

		// grpcRead returns (allowed, value). allowed == GetSecretValue succeeded.
		grpcRead := func(token string, id uint) (bool, string) {
			gctx := context.Background()
			if token != "" {
				gctx = metadata.NewOutgoingContext(gctx, metadata.Pairs("authorization", "Bearer "+token))
			}
			resp, err := w.grpc.GetSecretValue(gctx, &pb.GetSecretRequest{Id: uint32(id), IncludeValue: true})
			if err != nil {
				return false, ""
			}
			return true, resp.GetValue()
		}

		// readParity drives BOTH surfaces with the same token+secret and asserts parity.
		readParity := func(tokLabel, token string, sec paritySecret) {
			// Both reads start from a full budget, so neither surface is refused
			// for the wrong tokens earlier reads of this input sent. Nothing is
			// classified away: a refusal of the read itself still counts.
			resetTokenAuthFailureBudgets()
			restOK, restVal := restRead(token, sec.ref)
			grpcOK, grpcVal := grpcRead(token, sec.id)
			if restOK != grpcOK {
				t.Fatalf("AUTHZ PARITY VIOLATION reading %q as %s: REST allowed=%v, gRPC allowed=%v — a transport-dependent authorization decision",
					sec.ref, tokLabel, restOK, grpcOK)
			}
			if restOK && grpcOK {
				if restVal != sec.val {
					t.Fatalf("REST value integrity reading %q: got %q want %q", sec.ref, restVal, sec.val)
				}
				if grpcVal != sec.val {
					t.Fatalf("gRPC value integrity reading %q: got %q want %q", sec.ref, grpcVal, sec.val)
				}
			}
		}

		// createParity drives a secret CREATE over BOTH surfaces with the same principal +
		// project/env scope but DISTINCT names (authz is name-independent), and asserts the
		// allow/deny decision agrees. Both surfaces authorize via AuthorizePrincipal(
		// secrets.write, {project,env}) — REST inside the handler (the create route carries no
		// scoped-permission middleware), gRPC in the method — so a divergence is a real
		// transport-dependent write-authz bug. Distinct names avoid a duplicate-name confound;
		// created rows are dropped by name so a soak stays bounded.
		createParity := func(tokLabel, token string, proj int) {
			projID, envID := projFor(proj), envFor(proj)
			n := parityCreateSeq.Add(1)
			restName := fmt.Sprintf("pcp-rest-%d", n)
			grpcName := fmt.Sprintf("pcp-grpc-%d", n)

			body := fmt.Sprintf(`{"name":%q,"value":"v","project_id":%d,"environment_id":%d,"type":"password"}`, restName, projID, envID)
			rreq := httptest.NewRequest(http.MethodPost, "/api/v1/secrets/", strings.NewReader(body))
			rreq.Header.Set("Content-Type", "application/json")
			if token != "" {
				rreq.Header.Set("Authorization", "Bearer "+token)
			}
			rrec := httptest.NewRecorder()
			w.router.ServeHTTP(rrec, rreq)

			gctx := context.Background()
			if token != "" {
				gctx = metadata.NewOutgoingContext(gctx, metadata.Pairs("authorization", "Bearer "+token))
			}
			_, gerr := w.grpc.CreateSecret(gctx, &pb.CreateSecretRequest{
				Name: grpcName, Value: "v", ProjectId: uint32(projID), EnvironmentId: uint32(envID), Type: "password",
			})

			// Bounded soak: drop whatever got created (targeted by the unique names).
			w.db.Exec("DELETE FROM secret_nodes WHERE name = ? OR name = ?", restName, grpcName)

			// Classify each surface into a clean authz DECISION or a THIRD outcome, and assert
			// parity ONLY on clean allow-vs-deny. A third outcome on either side (e.g. the gRPC
			// invalid-token rate-limiter returning ResourceExhausted, a validation error, an
			// internal error) is not an authorization decision and can legitimately differ
			// across transports, so it is skipped — that keeps the oracle sound (no false
			// positive). allow = the create was authorized (2xx / gRPC OK); deny = refused by
			// authn/authz (401,403 / Unauthenticated,PermissionDenied).
			restDec := parityRESTDecision(rrec.Code)
			grpcDec := parityGRPCDecision(gerr)
			if restDec == "other" || grpcDec == "other" {
				return
			}
			if restDec != grpcDec {
				t.Fatalf("CREATE AUTHZ PARITY VIOLATION as %s in project %d: REST=%s (code=%d), gRPC=%s (err=%v) — transport-dependent write authorization",
					tokLabel, projID, restDec, rrec.Code, grpcDec, gerr)
			}
		}

		// mkTarget creates a fresh admin-owned secret for the mutation-parity probe (fixture
		// setup — create-authz parity is covered by createParity above). Returns (id, name);
		// id 0 signals a setup miss so the caller skips rather than asserts.
		mkTarget := func(proj int, tag string) (uint, string) {
			projID, envID := projFor(proj), envFor(proj)
			name := fmt.Sprintf("pmp-%s-%d", tag, parityMutSeq.Add(1))
			s, err := w.c.CreateSecret(ctx, &core.CreateSecretRequest{
				Name: name, Value: []byte("mut-target"), ProjectID: projID, EnvironmentID: envID,
				Type: "password", CreatedBy: "testadmin", OwnerID: w.adminID,
			})
			if err != nil || s == nil {
				return 0, name
			}
			return s.ID, name
		}

		// mutateParity drives an UPDATE or DELETE over BOTH transports against IDENTICAL fresh
		// admin-owned targets (one per surface) with the SAME principal token, and asserts the
		// allow/deny decision agrees. gRPC UpdateSecret/DeleteSecret and REST PUT /{id} /
		// DELETE /{id} each authorize the scoped secrets.write / secrets.delete check, so a
		// divergence is a real transport-dependent write/delete authz bug. Distinct per-surface
		// targets are required because delete/update MUTATE state — the two surfaces cannot
		// share one secret without the first attempt confounding the second. (On-demand ROTATE
		// is deliberately absent: gRPC SecretService has no rotate RPC — only SetSecretAutoRotate,
		// a different operation — so there is no cross-transport rotate decision to compare.)
		mutateParity := func(tokLabel, token, op string, proj int) {
			restID, restName := mkTarget(proj, "rest")
			grpcID, grpcName := mkTarget(proj, "grpc")
			defer w.db.Exec("DELETE FROM secret_nodes WHERE name = ? OR name = ?", restName, grpcName)
			if restID == 0 || grpcID == 0 {
				return // fixture setup failed — nothing to compare
			}

			rrec := httptest.NewRecorder()
			switch op {
			case "update":
				rreq := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/v1/secrets/%d", restID), strings.NewReader(`{"value":"mut-new-value"}`))
				rreq.Header.Set("Content-Type", "application/json")
				if token != "" {
					rreq.Header.Set("Authorization", "Bearer "+token)
				}
				w.router.ServeHTTP(rrec, rreq)
			case "delete":
				rreq := httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/v1/secrets/%d", restID), nil)
				if token != "" {
					rreq.Header.Set("Authorization", "Bearer "+token)
				}
				w.router.ServeHTTP(rrec, rreq)
			}

			gctx := context.Background()
			if token != "" {
				gctx = metadata.NewOutgoingContext(gctx, metadata.Pairs("authorization", "Bearer "+token))
			}
			var gerr error
			switch op {
			case "update":
				v := "mut-new-value"
				_, gerr = w.grpc.UpdateSecret(gctx, &pb.UpdateSecretRequest{Id: uint32(grpcID), Value: &v})
			case "delete":
				_, gerr = w.grpc.DeleteSecret(gctx, &pb.DeleteSecretRequest{Id: uint32(grpcID)})
			}

			restDec := parityRESTDecision(rrec.Code)
			grpcDec := parityGRPCDecision(gerr)
			if restDec == "other" || grpcDec == "other" {
				return
			}
			if restDec != grpcDec {
				t.Fatalf("%s AUTHZ PARITY VIOLATION as %s in project %d: REST=%s (code=%d), gRPC=%s (err=%v) — transport-dependent authorization",
					strings.ToUpper(op), tokLabel, projFor(proj), restDec, rrec.Code, grpcDec, gerr)
			}
		}

		// roleAssignParity drives a user-role ASSIGN over BOTH transports — REST
		// POST /api/v1/user-roles/ vs gRPC RoleService.AssignRole — granting the EMPTY
		// assignRole onto each surface's own throwaway grantee at the SAME fuzzed project
		// scope, with the SAME actor token, and asserts the allow/deny decision agrees. Both
		// paths authorize roles.assign AT THE TARGET SCOPE (a parity hardened in #342 — the
		// exact "not bypassable by switching transport" invariant). An empty role means the
		// granter-holds-the-permissions guard never fires, so the scoped roles.assign gate is
		// the only decision — and separate grantees keep the two surfaces from fighting over
		// one (user,role,scope) row. Any created assignment is dropped afterward.
		roleAssignParity := func(tokLabel, token string, proj int) {
			projID := projFor(proj)
			defer w.db.Exec("DELETE FROM user_roles WHERE role_id = ? AND user_id IN (?,?)", w.assignRole, w.granteeRestID, w.granteeGrpcID)

			body := fmt.Sprintf(`{"user_id":%d,"role_id":%d,"project_id":%d}`, w.granteeRestID, w.assignRole, projID)
			rreq := httptest.NewRequest(http.MethodPost, "/api/v1/user-roles/", strings.NewReader(body))
			rreq.Header.Set("Content-Type", "application/json")
			if token != "" {
				rreq.Header.Set("Authorization", "Bearer "+token)
			}
			rrec := httptest.NewRecorder()
			w.router.ServeHTTP(rrec, rreq)

			gctx := context.Background()
			if token != "" {
				gctx = metadata.NewOutgoingContext(gctx, metadata.Pairs("authorization", "Bearer "+token))
			}
			pid := uint32(projID)
			_, gerr := w.roles.AssignRole(gctx, &pb.AssignRoleRequest{
				UserId: uint32(w.granteeGrpcID), RoleId: uint32(w.assignRole), ProjectId: &pid,
			})

			restDec := parityRESTDecision(rrec.Code)
			grpcDec := parityGRPCDecision(gerr)
			if restDec == "other" || grpcDec == "other" {
				return
			}
			if restDec != grpcDec {
				t.Fatalf("ROLE-ASSIGN AUTHZ PARITY VIOLATION as %s at project %d: REST=%s (code=%d), gRPC=%s (err=%v) — transport-dependent roles.assign decision",
					tokLabel, projID, restDec, rrec.Code, grpcDec, gerr)
			}
		}

		// accountStateParity exercises the ACCOUNT-STATE cross-cutting gate (P3) as a live
		// differential: a freshly-minted user is granted read on secret A, its own fresh
		// session is proven to read A over BOTH transports (positive control — otherwise the
		// post-suspend assertion is vacuous), then the user is SUSPENDED and the SAME token is
		// read again over both surfaces.
		//
		// Two sound assertions, neither able to false-positive:
		//   - ABSOLUTE: a suspended account must NOT still return the secret on either surface
		//     (a login-blocked account reading a secret is unambiguously wrong). Asserted per
		//     surface, so it also catches the case where BOTH wrongly allow.
		//   - PARITY: the two surfaces must AGREE (REST-allowed == gRPC-allowed) — a suspend
		//     that lands on one transport but not the other is a transport-dependent bypass.
		//
		// The subtle part is the REST auth-cache: SuspendUser evicts the suspended session's
		// cached identity through the wired invalidator (buildParityWorld), so the REST fast
		// path re-validates on the next request and denies — matching gRPC (no cache). Without
		// that eviction a suspended user keeps reading over REST for the positive-cache TTL
		// while gRPC denies: exactly the #r125-H2 / #1911 auth-cache-propagation gap this
		// differential is here to catch. Each invocation mints a NEW user so parallel fuzz
		// workers never fight over one account's state; its grants are dropped afterward.
		accountStateParity := func() {
			n := parityStateSeq.Add(1)
			uname := fmt.Sprintf("pstate-%d", n)
			u, cerr := w.c.CreateUser(ctx, &core.CreateUserRequest{Username: uname, Email: uname + "@x.io", Password: parityStatePassword})
			if cerr != nil || u == nil {
				return
			}
			defer w.db.Exec("DELETE FROM user_roles WHERE user_id = ?", u.ID)
			if e := w.c.AssignUserRole(ctx, 0, u.ID, w.readerRole, core.Scope{ProjectID: w.projAID}, false); e != nil {
				return
			}
			sess, _, lerr := w.c.Login(ctx, &core.LoginRequest{Username: uname, Password: parityStatePassword})
			if lerr != nil || sess == nil {
				return
			}
			tok := sess.SessionToken

			// Positive control: both surfaces must read A now, else the post-suspend check is
			// vacuous and we skip it (no false positive).
			resetTokenAuthFailureBudgets()
			if preR, _ := restRead(tok, w.secA.ref); !preR {
				return
			}
			if preG, _ := grpcRead(tok, w.secA.id); !preG {
				return
			}

			if e := w.c.SuspendUser(ctx, w.adminID, u.ID); e != nil {
				return
			}

			resetTokenAuthFailureBudgets()
			restOK, restVal := restRead(tok, w.secA.ref)
			grpcOK, grpcVal := grpcRead(tok, w.secA.id)
			// ABSOLUTE: a suspended account must be denied on each surface.
			if restOK {
				t.Fatalf("SUSPENDED-ACCOUNT BYPASS (REST): a suspended user still read %q over REST after SuspendUser (value-present=%v) — the auth-cache did not reflect the suspension", w.secA.ref, restVal == w.secA.val)
			}
			if grpcOK {
				t.Fatalf("SUSPENDED-ACCOUNT BYPASS (gRPC): a suspended user still read %q over gRPC after SuspendUser (value-present=%v)", w.secA.ref, grpcVal == w.secA.val)
			}
			// PARITY (kept explicit for symmetry with the other probes; the two absolute
			// checks above already force both to deny, so this can only differ if one of them
			// was somehow skipped).
			if restOK != grpcOK {
				t.Fatalf("SUSPENDED-ACCOUNT PARITY VIOLATION reading %q: REST allowed=%v, gRPC allowed=%v — transport-dependent enforcement of account suspension", w.secA.ref, restOK, grpcOK)
			}
		}

		secFor := func(sel byte) paritySecret {
			if sel%2 == 1 {
				return w.secB
			}
			return w.secA
		}
		tokenFor := func(mode, who byte) (string, string) {
			switch mode % 4 {
			case 0:
				return "no-token", ""
			case 1:
				return "garbage-token", "garbage-not-a-real-token"
			case 2:
				return "admin", w.adminTok
			default:
				p := w.principals[int(who)%len(w.principals)]
				return "principal", p.token
			}
		}

		const maxSteps = 40
		for i := 0; i+2 < len(program) && i < maxSteps*3; i += 3 {
			switch program[i] % 8 {
			case 0:
				grant(int(program[i+1]), int(program[i+2]))
			case 1:
				revoke(int(program[i+1]), int(program[i+2]))
			case 2:
				label, tok := tokenFor(program[i+1], program[i+2])
				readParity(label, tok, secFor(program[i+2]))
			case 3:
				grantWrite(int(program[i+1]), int(program[i+2]))
			case 4:
				label, tok := tokenFor(program[i+1], program[i+2])
				createParity(label, tok, int(program[i+2]))
			case 5:
				label, tok := tokenFor(program[i+1], program[i+2])
				mutateParity(label, tok, "update", int(program[i+2]))
			case 6:
				label, tok := tokenFor(program[i+1], program[i+2])
				mutateParity(label, tok, "delete", int(program[i+2]))
			default: // 7
				label, tok := tokenFor(program[i+1], program[i+2])
				roleAssignParity(label, tok, int(program[i+2]))
			}
		}
		// Anchors, every iteration regardless of input:
		readParity("admin", w.adminTok, w.secA)                      // read: both allow
		readParity("outsider", w.principals[2].token, w.secB)        // read: both deny (ungranted)
		readParity("no-token", "", w.secA)                           // read: both deny (unauthenticated)
		createParity("admin", w.adminTok, 0)                         // create: both allow (admin has write)
		createParity("outsider", w.principals[2].token, 0)           // create: both deny (no write grant)
		createParity("no-token", "", 0)                              // create: both deny (unauthenticated)
		mutateParity("admin", w.adminTok, "update", 0)               // update: both allow
		mutateParity("no-token", "", "update", 0)                    // update: both deny (unauthenticated)
		mutateParity("admin", w.adminTok, "delete", 0)               // delete: both allow
		mutateParity("outsider", w.principals[2].token, "delete", 0) // delete: both deny (no delete perm)
		roleAssignParity("admin", w.adminTok, 0)                     // assign: both allow (admin has roles.assign)
		roleAssignParity("outsider", w.principals[2].token, 0)       // assign: both deny (no roles.assign)
		roleAssignParity("no-token", "", 0)                          // assign: both deny (unauthenticated)

		// Account-state gate (P3): mints a fresh user + a fresh session (bcrypt), so gate it
		// (~1 in 4 inputs) to keep average throughput high, like the other heavy probes.
		if len(program) >= 1 && program[0]%4 == 2 {
			accountStateParity()
		}
	})
}

// parityBudgetSpendingProgram reads secret A with a garbage token one time more
// than either transport's failed-token budget allows (10), then reads it as the
// admin. Before readParity reset the budgets per read, gRPC refused the admin
// with ResourceExhausted while REST served it from its identity cache.
func parityBudgetSpendingProgram() []byte {
	const wrongReads = 11
	var p []byte
	for range wrongReads {
		p = append(p, 2, 1, 0) // read, garbage-token, secret A
	}
	return append(p, 2, 2, 0) // read, admin, secret A
}
