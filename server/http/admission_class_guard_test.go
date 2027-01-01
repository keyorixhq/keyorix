package http

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/keyorixhq/keyorix/internal/admission"
	"github.com/keyorixhq/keyorix/internal/guardrules"
	_ "github.com/keyorixhq/keyorix/server/proto/pb"
)

// admissionCandidateWords are the path and method-name words that mark a route
// as a possible narrowing or emergency operation (ADR-142 implementation PR 1
// guard). Lower case, compared against the path or the method name with "-"
// and "_" removed for gRPC.
var admissionCandidateWords = []string{"revoke", "suspend", "lock", "remove", "end-impersonation", "break-glass"}

// isAdmissionCandidateREST is the candidate rule for a REST route.
func isAdmissionCandidateREST(method, pattern string) bool {
	if method == http.MethodDelete {
		return true
	}
	p := strings.ToLower(pattern)
	return slices.ContainsFunc(admissionCandidateWords, func(w string) bool { return strings.Contains(p, w) })
}

// isAdmissionCandidateGRPC is the candidate rule for a gRPC method name.
func isAdmissionCandidateGRPC(name string) bool {
	n := strings.ToLower(name)
	if strings.HasPrefix(n, "delete") {
		return true
	}
	return slices.ContainsFunc(admissionCandidateWords, func(w string) bool {
		return strings.Contains(n, strings.ReplaceAll(w, "-", ""))
	})
}

var chiTrailingRoot = regexp.MustCompile(`(.)/$`)

// apiV1Routes returns every "METHOD /api/v1/pattern" the real router registers.
func apiV1Routes(t *testing.T) []string {
	t.Helper()
	routes, ok := newBodyLimitRouter(t).(chi.Routes)
	require.True(t, ok, "NewRouter must return a chi router so its routes can be walked")
	var out []string
	require.NoError(t, chi.Walk(routes, func(method, pattern string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if strings.HasPrefix(pattern, "/api/v1/") {
			out = append(out, method+" "+chiTrailingRoot.ReplaceAllString(pattern, "$1"))
		}
		return nil
	}))
	return out
}

// grpcFullMethods returns every keyorix.v1 RPC as "/keyorix.v1.Service/Method".
func grpcFullMethods() []string {
	var out []string
	protoregistry.GlobalFiles.RangeFiles(func(fd protoreflect.FileDescriptor) bool {
		if fd.Package() != "keyorix.v1" {
			return true
		}
		for i := range fd.Services().Len() {
			sd := fd.Services().Get(i)
			for j := range sd.Methods().Len() {
				out = append(out, "/"+string(sd.FullName())+"/"+string(sd.Methods().Get(j).Name()))
			}
		}
		return true
	})
	return out
}

// TestAdmissionClass_EveryCandidateRouteClassified is the ADR-142 PR 1 guard:
// every /api/v1 route and keyorix.v1 RPC that the candidate rule matches (a
// DELETE, or a path or method name with revoke, suspend, lock, remove,
// end-impersonation or break-glass) has a row in the admission class table, as
// narrowing, emergency, or normal with a reason. Without it a new revoke route
// would silently be refused under overload. It also fails on a table row whose
// route or method no longer exists, and on a normal row without a reason.
//
// What it does not see: a narrowing operation whose path and name carry none of
// the words (for example a state transition chosen by the request body); those
// rows are added by hand, and TestAdmission_NarrowingAndEmergencyRoutesNeverRefused
// pins the ADR's list.
func TestAdmissionClass_EveryCandidateRouteClassified(t *testing.T) {
	g := guardrules.Rollout(t)
	restTable, grpcTable := admission.RESTTable(), admission.GRPCTable()

	rest := apiV1Routes(t)
	require.Greater(t, len(rest), 300, "route walk found too few /api/v1 routes; the walk is broken")
	for _, k := range rest {
		method, pattern, _ := strings.Cut(k, " ")
		if _, ok := restTable[k]; !ok && isAdmissionCandidateREST(method, pattern) {
			g.Errorf("REST route %q is a narrowing candidate but has no row in internal/admission restClasses: classify it as Narrowing, Emergency, or Normal with a reason", k)
		}
		if (strings.HasSuffix(pattern, ".csv") || strings.HasSuffix(pattern, "/export")) && restTable[k].Class != admission.Export {
			g.Errorf("REST route %q is an export but is not classified Export in internal/admission restClasses", k)
		}
	}
	for k, e := range restTable {
		if !slices.Contains(rest, k) {
			g.Errorf("restClasses row %q names no registered route", k)
		}
		if e.Class == admission.Normal && strings.TrimSpace(e.Reason) == "" {
			g.Errorf("restClasses row %q is Normal without a reason", k)
		}
	}

	methods := grpcFullMethods()
	require.Greater(t, len(methods), 50, "proto registry walk found too few keyorix.v1 methods; the walk is broken")
	for _, m := range methods {
		name := m[strings.LastIndex(m, "/")+1:]
		if _, ok := grpcTable[m]; !ok && isAdmissionCandidateGRPC(name) {
			g.Errorf("gRPC method %q is a narrowing candidate but has no row in internal/admission grpcClasses", m)
		}
	}
	for k, e := range grpcTable {
		if !slices.Contains(methods, k) {
			g.Errorf("grpcClasses row %q names no registered method", k)
		}
		if e.Class == admission.Normal && strings.TrimSpace(e.Reason) == "" {
			g.Errorf("grpcClasses row %q is Normal without a reason", k)
		}
	}
}
