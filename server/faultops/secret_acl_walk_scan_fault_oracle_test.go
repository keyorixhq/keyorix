package faultops

// secret_acl_walk_scan_fault_oracle_test.go — oracle (h) for every read of the
// per-secret ACL walk under a fault that is NOT shaped like a lost connection
// (#5972).
//
// The fuzzer arms its lookup methods with errFuzzOutage, a refused connection,
// which core.IsAuthorizeTransient recognises by type. A read the walk does not
// classify itself therefore passed the oracle while a scan error (a row the driver
// cannot decode, a schema mismatch) on the same read still answered 403 /
// PermissionDenied: the ancestor chain, the grant node and the grantee's
// membership did exactly that until #5972. This test drives a REST and a gRPC
// secret read by a user whose only access is an ACL grant on the secret's folder,
// arms each read of the walk in turn with a scan error, and requires:
//
//   - the answer is not a verdict (oracle (h)) and is exactly 503 / Unavailable;
//   - the answer is byte-identical for every faulted read AND for a user who holds
//     no grant at all, so the outage says nothing about whether an ACL row exists;
//   - unfaulted, the grant still allows and a user without one still gets the
//     plain 403 / PermissionDenied, text unchanged.
//
// What it does not do: it covers the two secret-read transports below, not every
// per-secret gate (they share AuthorizeSecretAction); a fault on a read outside
// the walk is the general sweep's business.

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

// errFuzzScan is a storage fault with no connection shape: no net.Error, driver,
// pgconn or errno type, only the text database/sql gives an undecodable row.
var errFuzzScan = fmt.Errorf("%w: sql: Scan error on column index 2, name \"project_id\": converting NULL to uint is unsupported", errFuzzInjected)

// aclWalkReads are the storage reads of core.HasSecretACL for a grant inherited
// from a folder, in walk order.
var aclWalkReads = []string{"GetSecretACL", "GetSecretAncestors", "GetSecret", "IsProjectMember"}

type aclWalkWorld struct {
	w                      *faultWorld
	secretID               uint
	grantToken, plainToken string
}

func newACLWalkWorld(t *testing.T) *aclWalkWorld {
	t.Helper()
	ctx := context.Background()
	w := newFaultWorld(t, nil)
	sid, err := createSecretNamedForFuzz(ctx, w, "acl-walk-secret")
	if err != nil {
		t.Fatal(err)
	}
	folder := &models.SecretNode{ProjectID: 1, EnvironmentID: 1, Name: "acl-walk-folder", Type: "folder", Status: "active"}
	if err := w.db.Create(folder).Error; err != nil {
		t.Fatal(err)
	}
	if err := w.db.Model(&models.SecretNode{}).Where("id = ?", sid).Update("parent_id", folder.ID).Error; err != nil {
		t.Fatal(err)
	}
	admin, err := w.faulty.GetUserByUsername(ctx, "faultadmin")
	if err != nil {
		t.Fatal(err)
	}
	token := func(name string, grant bool) string {
		u, err := w.core.CreateUser(ctx, &core.CreateUserRequest{
			Username: name, Email: name + "@example.com", DisplayName: name, Password: errorClassProbePassword,
		})
		if err != nil {
			t.Fatal(err)
		}
		if grant {
			// A member (GrantSecretACL requires it) whose grant is on the folder, so
			// the walk reads every row: the secret's own ACL, the ancestor chain, the
			// folder's ACL, the folder node and the membership.
			if err := addProjectMemberForFuzz(ctx, w, 1, u.ID); err != nil {
				t.Fatal(err)
			}
			if err := w.core.GrantSecretACL(ctx, admin.ID, folder.ID, u.ID, []string{"secrets.read"}); err != nil {
				t.Fatal(err)
			}
		}
		s, _, err := w.core.Login(ctx, &core.LoginRequest{Username: name, Password: errorClassProbePassword})
		if err != nil {
			t.Fatal(err)
		}
		return s.SessionToken
	}
	return &aclWalkWorld{w: w, secretID: sid, grantToken: token("aclwalker", true), plainToken: token("aclplain", false)}
}

// read performs the secret read on transport ("REST" or "gRPC") as token and
// returns the answer in opResult.Detail form ("HTTP <code>: <body>" or
// "<Code>: <message>").
func (a *aclWalkWorld) read(t *testing.T, transport, token string) opResult {
	t.Helper()
	ctx := context.Background()
	if transport == "REST" {
		st, body, err := httpJSONAs(ctx, a.w, token, http.MethodGet, fmt.Sprintf("/api/v1/secrets/%d", a.secretID), nil)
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

// walkNth returns the call number (counted from Arm) of method's call inside the
// walk, from an unfaulted call log: the first GetSecretAncestors after the
// secret's own ACL read, and for the other reads the first call after the
// folder's ACL read (the second GetSecretACL), GetSecretACL itself being that read.
func walkNth(calls []faultstorage.CallRecord, method string) int {
	n, aclReads := 0, 0
	for _, rec := range calls {
		if rec.Method == "GetSecretACL" {
			aclReads++
		}
		if rec.Method != method {
			continue
		}
		n++
		switch {
		case method == "GetSecretACL" && aclReads == 2,
			method == "GetSecretAncestors" && aclReads == 1,
			method != "GetSecretACL" && method != "GetSecretAncestors" && aclReads >= 2:
			return n
		}
	}
	return 0
}

// faultedRead arms method#nth with errFuzzScan for one read and returns the
// answer and whether the fault fired inside the walk (after the first ACL read).
func (a *aclWalkWorld) faultedRead(t *testing.T, transport, token, method string, nth int) (opResult, bool) {
	t.Helper()
	from := len(a.w.faulty.Calls())
	a.w.faulty.Arm(&faultstorage.FaultSpec{Method: method, NthCall: nth, Kind: faultstorage.KindError, Err: errFuzzScan})
	res := a.read(t, transport, token)
	a.w.faulty.Arm(nil)
	inWalk, seenACL := false, false
	for _, rec := range a.w.faulty.Calls()[from:] {
		seenACL = seenACL || rec.Method == "GetSecretACL"
		if rec.Fired {
			inWalk = seenACL || method == "GetSecretACL"
		}
	}
	return res, inWalk
}

func (a *aclWalkWorld) probe(t *testing.T, transport, token string) (opResult, []faultstorage.CallRecord) {
	t.Helper()
	a.w.faulty.Arm(nil)
	from := len(a.w.faulty.Calls())
	res := a.read(t, transport, token)
	return res, a.w.faulty.Calls()[from:]
}

func TestSecretACLWalk_ScanFaultIsOutageNotVerdict(t *testing.T) {
	a := newACLWalkWorld(t)
	for _, tc := range []struct {
		transport, want, refusal string
	}{
		// The refusals are the exact answers on main before #5972.
		{"REST", "HTTP 503", "HTTP 403: {\"code\":403,\"error\":\"Forbidden\",\"message\":\"Insufficient permissions\"}\n"},
		{"gRPC", codes.Unavailable.String(), "PermissionDenied: insufficient permissions"},
	} {
		t.Run(tc.transport, func(t *testing.T) {
			// Warm the session and permission caches, so the probe's call log is the
			// one the faulted runs replay.
			a.read(t, tc.transport, a.grantToken)
			a.read(t, tc.transport, a.plainToken)

			ok, calls := a.probe(t, tc.transport, a.grantToken)
			if !ok.Success {
				t.Fatalf("precondition: the folder grant must allow the read unfaulted, got %s", ok.Detail)
			}
			refused, plainCalls := a.probe(t, tc.transport, a.plainToken)
			if refused.Success || refused.Detail != tc.refusal {
				t.Fatalf("control: a user without a grant must get %s, got %s", tc.refusal, refused.Detail)
			}
			t.Logf("unfaulted refusal: %s", refused.Detail)

			answers := map[string]string{}
			judge := func(label, method string, res opResult, inWalk bool) {
				if !inWalk {
					t.Errorf("%s: the %s fault did not fire inside the ACL walk", label, method)
					return
				}
				in := oracleInput{op: tc.transport + " GET secret", method: method, kind: faultstorage.KindError, nth: 1, result: res}
				if isVerdictShapedAnswer(res) {
					t.Errorf("%s: %s", label, lookupVerdictViolationAny(in))
				}
				if !strings.HasPrefix(res.Detail, tc.want) {
					t.Errorf("%s: want %s, got %s", label, tc.want, res.Detail)
				}
				answers[label] = res.Detail
			}
			for _, m := range aclWalkReads {
				nth := walkNth(calls, m)
				if nth == 0 {
					t.Fatalf("%s is not read by the ACL walk of this request: the fixture no longer exercises it", m)
				}
				res, inWalk := a.faultedRead(t, tc.transport, a.grantToken, m, nth)
				judge("grant/"+m, m, res, inWalk)
			}
			// No grant row anywhere: the reads a grant-less walk makes, faulted the
			// same way, must answer the same bytes.
			for _, m := range []string{"GetSecretACL", "GetSecretAncestors"} {
				nth := 1
				if m == "GetSecretACL" {
					nth = walkNth(plainCalls, m)
				}
				res, inWalk := a.faultedRead(t, tc.transport, a.plainToken, m, nth)
				judge("nogrant/"+m, m, res, inWalk)
			}
			first := ""
			for label, d := range answers {
				if first == "" {
					first = d
					continue
				}
				if d != first {
					t.Errorf("the outage answer differs (%s: %q vs %q): it must not reveal which row exists", label, d, first)
				}
			}
			// The refusal is unchanged after the faulted runs.
			if again, _ := a.probe(t, tc.transport, a.plainToken); again.Detail != refused.Detail {
				t.Errorf("the refusal changed: %q, was %q", again.Detail, refused.Detail)
			}
		})
	}
}

// lookupVerdictViolationAny is oracle (h)'s message for an authorization read (the ACL
// walk, the share term) whether or not the method is on the fuzzer's lookup list
// (GetSecretACL, GetSecret and ListSharesBySecret are not: they are also ordinary
// target or listing reads).
func lookupVerdictViolationAny(in oracleInput) string {
	if msg := lookupVerdictViolation(in); msg != "" {
		return msg
	}
	return fmt.Sprintf("ORACLE (h) VIOLATION — a storage fault on the authorization read %s answered a verdict, not an outage: %s",
		in.method, in.result.Detail)
}
