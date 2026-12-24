package faultops

// authorize_lookup_scan_fault_oracle_test.go — oracle (h) for the authorization
// lookups outside the per-secret ACL walk under a fault that is NOT shaped like a
// lost connection (#5978).
//
// The fuzzer arms authzReadMethods with errFuzzOutage, a refused connection, which
// core.IsAuthorizeTransient recognises by type. Role resolution, role-scope
// discovery and the share term returned their storage error raw, so a scan error
// on those reads still answered 403 / PermissionDenied. This test is the
// scan-shaped arming of oracle (h) for three requests by a project member who
// holds no permission-bearing role:
//
//   - a REST and a gRPC secret read by a user whose only access is a read share
//     (role resolution, then the share term: the share list and the membership);
//   - a REST GET /api/v1/shares/owned by a user with no secrets.read anywhere
//     (HoldsPermissionInAnyScope: role resolution and role-scope discovery).
//
// Every call the unfaulted request makes to a method of authzReadMethods or to
// ListSharesBySecret is armed in turn with errFuzzScan, and the answer must not be
// a verdict and must be exactly 503 / Unavailable, byte-identical across faults.
// Unfaulted, the share still allows and the refusals keep their exact text.
//
// What it does not do: machine principals (ResolveMachinePermissionAt,
// GetMachineRoleScopes) and the live-owner membership read are covered in core
// (TestAuthorizeLookupScanFault_IsOutageClass); the transports map them through
// the same IsAuthorizeTransient check this test drives.

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type authzLookupWorld struct {
	w                      *faultWorld
	secretID               uint
	shareToken, plainToken string
}

func newAuthzLookupWorld(t *testing.T) *authzLookupWorld {
	t.Helper()
	ctx := context.Background()
	w := newFaultWorld(t, nil)
	sid, err := createSecretNamedForFuzz(ctx, w, "authz-lookup-secret")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := w.faulty.GetUserByUsername(ctx, "faultadmin")
	if err != nil {
		t.Fatal(err)
	}
	// A role with no permissions: its holders are project members (IsProjectMember,
	// so a share applies to them) whose role grants nothing.
	empty := &models.Role{Name: "authz-lookup-empty"}
	if err := w.db.Create(empty).Error; err != nil {
		t.Fatal(err)
	}
	token := func(name string, share bool) string {
		u, err := w.core.CreateUser(ctx, &core.CreateUserRequest{
			Username: name, Email: name + "@example.com", DisplayName: name, Password: errorClassProbePassword,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.db.Create(&models.UserRole{UserID: u.ID, RoleID: empty.ID, ProjectID: 1}).Error; err != nil {
			t.Fatal(err)
		}
		if share {
			if err := w.db.Create(&models.ShareRecord{SecretID: sid, OwnerID: admin.ID, RecipientID: u.ID, Permission: "read"}).Error; err != nil {
				t.Fatal(err)
			}
		}
		s, _, err := w.core.Login(ctx, &core.LoginRequest{Username: name, Password: errorClassProbePassword})
		if err != nil {
			t.Fatal(err)
		}
		return s.SessionToken
	}
	return &authzLookupWorld{w: w, secretID: sid, shareToken: token("lkshare", true), plainToken: token("lkplain", false)}
}

// do performs op ("REST secret", "gRPC secret" or "REST owned") as token and
// returns the answer in opResult.Detail form.
func (a *authzLookupWorld) do(t *testing.T, op, token string) opResult {
	t.Helper()
	ctx := context.Background()
	switch op {
	case "REST secret", "REST owned":
		path := fmt.Sprintf("/api/v1/secrets/%d", a.secretID)
		if op == "REST owned" {
			path = "/api/v1/shares/owned"
		}
		st, body, err := httpJSONAs(ctx, a.w, token, http.MethodGet, path, nil)
		if err != nil {
			t.Fatal(err)
		}
		return opResult{Success: st/100 == 2, Detail: fmt.Sprintf("HTTP %d: %s", st, body)}
	}
	gctx := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+token))
	_, err := pb.NewSecretServiceClient(a.w.grpcConn).GetSecret(gctx, &pb.GetSecretRequest{Id: uint32(a.secretID)})
	if err == nil {
		return opResult{Success: true, Detail: codes.OK.String()}
	}
	s := status.Convert(err)
	return opResult{Detail: s.Code().String() + ": " + s.Message()}
}

func (a *authzLookupWorld) probe(t *testing.T, op, token string) (opResult, []faultstorage.CallRecord) {
	t.Helper()
	a.w.faulty.Arm(nil)
	from := len(a.w.faulty.Calls())
	res := a.do(t, op, token)
	return res, a.w.faulty.Calls()[from:]
}

// authzLookupTargets lists, from an unfaulted call log, every (method, nth) the
// request makes to an authorization lookup: authzReadMethods plus the share term's
// ListSharesBySecret (not on that list: it is also an ordinary listing read).
func authzLookupTargets(calls []faultstorage.CallRecord) [][2]any {
	seen := map[string]int{}
	var out [][2]any
	for _, rec := range calls {
		if !authzReadMethods[rec.Method] && rec.Method != "ListSharesBySecret" {
			continue
		}
		seen[rec.Method]++
		out = append(out, [2]any{rec.Method, seen[rec.Method]})
	}
	return out
}

func TestAuthorizeLookup_ScanFaultIsOutageNotVerdict(t *testing.T) {
	a := newAuthzLookupWorld(t)
	for _, tc := range []struct {
		op, want, refusal string
		allowToken        bool   // the share token is allowed unfaulted (secret reads)
		mustArm           string // a method the request must read, or the fixture is broken
		// identityLoad: a read the gRPC auth interceptor makes to load the caller's
		// identity before any authorization decision. Judged by oracle (h) only: it
		// answers Internal for every fault shape, a separate defect (#6003).
		identityLoad string
	}{
		{"REST secret", "HTTP 503", "HTTP 403: {\"code\":403,\"error\":\"Forbidden\",\"message\":\"Insufficient permissions\"}\n", true, "ListSharesBySecret", ""},
		{"gRPC secret", codes.Unavailable.String(), "PermissionDenied: insufficient permissions", true, "ListSharesBySecret", "GetUserPermissions"},
		{"REST owned", "HTTP 503", "", false, "GetUserRoleScopes", ""},
	} {
		t.Run(tc.op, func(t *testing.T) {
			token := a.plainToken
			if tc.allowToken {
				token = a.shareToken
			}
			// Warm the session and permission caches, so the probe's call log is the
			// one the faulted runs replay.
			a.do(t, tc.op, token)
			a.do(t, tc.op, a.plainToken)

			ok, calls := a.probe(t, tc.op, token)
			if tc.allowToken && !ok.Success {
				t.Fatalf("precondition: the read share must allow unfaulted, got %s", ok.Detail)
			}
			refused, _ := a.probe(t, tc.op, a.plainToken)
			if refused.Success || !isVerdictShapedAnswer(refused) || (tc.refusal != "" && refused.Detail != tc.refusal) {
				t.Fatalf("control: a member without a grant must get a plain refusal %q, got %s", tc.refusal, refused.Detail)
			}
			t.Logf("unfaulted refusal: %s", refused.Detail)

			targets := authzLookupTargets(calls)
			armed := map[string]bool{}
			first := ""
			for _, tg := range targets {
				method, nth := tg[0].(string), tg[1].(int)
				armed[method] = true
				a.w.faulty.Arm(&faultstorage.FaultSpec{Method: method, NthCall: nth, Kind: faultstorage.KindError, Err: errFuzzScan})
				from := len(a.w.faulty.Calls())
				res := a.do(t, tc.op, token)
				a.w.faulty.Arm(nil)
				fired := false
				for _, rec := range a.w.faulty.Calls()[from:] {
					fired = fired || rec.Fired
				}
				label := fmt.Sprintf("%s#%d", method, nth)
				if !fired {
					t.Errorf("%s: the fault did not fire", label)
					continue
				}
				in := oracleInput{op: tc.op, method: method, kind: faultstorage.KindError, nth: nth, result: res}
				if isVerdictShapedAnswer(res) {
					t.Errorf("%s: %s", label, lookupVerdictViolationAny(in))
				}
				if method == tc.identityLoad {
					t.Logf("%s (identity load, oracle (h) only): %s", label, res.Detail)
					continue
				}
				if !strings.HasPrefix(res.Detail, tc.want) {
					t.Errorf("%s: want %s, got %s", label, tc.want, res.Detail)
				}
				if first == "" {
					first = res.Detail
				} else if res.Detail != first {
					t.Errorf("%s: the outage answer differs (%q vs %q)", label, res.Detail, first)
				}
				t.Logf("%s: %s", label, res.Detail)
			}
			if !armed[tc.mustArm] {
				t.Fatalf("%s is not read by this request (armed: %v): the fixture no longer exercises it", tc.mustArm, armed)
			}
			if again, _ := a.probe(t, tc.op, a.plainToken); again.Detail != refused.Detail {
				t.Errorf("the refusal changed: %q, was %q", again.Detail, refused.Detail)
			}
		})
	}
}
