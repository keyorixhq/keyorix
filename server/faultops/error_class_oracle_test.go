package faultops

// error_class_oracle_test.go — oracle (i), the error-class oracle
// (docs/fuzzing/failopen-oracle.md, "Error classes"). A handler's status code
// is a decision a caller acts on, so it must name the real cause:
//
//   - a storage fault (FaultyStorage, any non-none kind) that makes the op fail
//     must answer an outage: HTTP 5xx or gRPC Internal/Unavailable/Unknown/
//     Aborted/DeadlineExceeded. 404/NotFound reads as "absent", 400/409/422 as
//     "your input", 401/403 as a verdict;
//   - with no fault: a request without credentials must answer 401 /
//     Unauthenticated, a request by an authenticated user without any role 403
//     / PermissionDenied, and a malformed JSON body a 4xx that is not 401/403/404
//     (never 5xx, never 2xx).
//
// The targets are the opCatalog entries of the families below; opCatalog keys
// are pinned to the live route/method registration by
// TestOperationCatalogKeysAreRegistered, so the table follows the router.
//
// What it does not judge: a faulted op that SUCCEEDS (with empty or partial
// data) is oracle (a)/(c)'s business; a lookup fault answered 401/403 is
// oracle (h)'s (lookup_verdict_status_oracle_test.go) and is left to it, with
// the reviewed oracleAByDesignErrors rows. Only KindError at the first call of
// each method the op makes is swept here (the fuzzer covers the rest).

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/guardrules"
)

// errorClassFamilies are the route and service prefixes swept (after the
// "REST <METHOD> " or "GRPC " part of the key).
var errorClassFamilies = []string{
	"/api/v1/secrets/", "/api/v1/groups/", "/api/v1/roles/",
	"keyorix.v1.SecretService.", "keyorix.v1.GroupService.", "keyorix.v1.RoleService.",
}

// errorClassKnownRow is one known-open row: it matches every problem key
// "<op>|<method or mode:name>" whose two parts equal op and what ("*" matches
// any), so one root cause shared by many routes is one row.
// A byDesign row (id is then the reason) records a reviewed answer that is
// right for that route; it must keep matching or it is stale.
type errorClassKnownRow struct {
	op, what, id string
	byDesign     bool
}

// errorClassKnownOpen holds the results of the survey on main that stay open
// (registered by registerErrorClassKnownOpen from init(), one file per row).
var errorClassKnownOpen []errorClassKnownRow

func registerErrorClassKnownOpen(op, what, id string) { //nolint:unused // empty since OUTAGE-CLASS-1; the next row is a new file, see REGISTRY-ENTRIES.md
	errorClassKnownOpen = append(errorClassKnownOpen, errorClassKnownRow{op: op, what: what, id: id})
}

func registerErrorClassByDesign(op, what, reason string) {
	errorClassKnownOpen = append(errorClassKnownOpen, errorClassKnownRow{op: op, what: what, id: reason, byDesign: true})
}

func (r errorClassKnownRow) matches(key string) bool {
	op, what, _ := strings.Cut(key, "|")
	// A "*" what covers the faulted methods only; a request-class key
	// ("mode:...") is matched by a row that names the mode.
	return (r.op == "*" || r.op == op) &&
		(r.what == what || (r.what == "*" && !strings.HasPrefix(what, errorClassModeSuffix)))
}

// errorClassTargets returns the opCatalog keys in errorClassFamilies, sorted;
// perFamily > 0 keeps only the first perFamily keys of each family.
func errorClassTargets(perFamily int) []string {
	var out []string
	taken := map[string]int{}
	for _, op := range opCatalog {
		route := op.Key
		if _, rest, ok := strings.Cut(route, " "); ok {
			route = rest
		}
		if strings.HasPrefix(op.Key, "REST ") {
			_, route, _ = strings.Cut(route, " ")
		}
		fam := slices.IndexFunc(errorClassFamilies, func(p string) bool { return strings.HasPrefix(route, p) })
		if fam >= 0 {
			out = append(out, op.Key)
		}
	}
	slices.Sort(out)
	if perFamily <= 0 {
		return out
	}
	return slices.DeleteFunc(out, func(key string) bool {
		fam := slices.IndexFunc(errorClassFamilies, func(p string) bool { return strings.Contains(key, " "+p) })
		taken[errorClassFamilies[fam]]++
		return taken[errorClassFamilies[fam]] > perFamily
	})
}

// httpStatusOf parses httpResult's "HTTP <code>: ..." detail.
func httpStatusOf(detail string) (int, bool) {
	var code int
	if _, err := fmt.Sscanf(detail, "HTTP %d", &code); err != nil {
		return 0, false
	}
	return code, true
}

// grpcCodeOf parses the gRPC result builders' "<Code>: ..." detail.
func grpcCodeOf(detail string) (codes.Code, bool) {
	name, _, _ := strings.Cut(detail, ":")
	for c := codes.OK; c <= codes.Unauthenticated; c++ {
		if c.String() == name {
			return c, true
		}
	}
	return 0, false
}

var outageCodes = []codes.Code{codes.Internal, codes.Unavailable, codes.Unknown, codes.Aborted, codes.DeadlineExceeded}

// errorClassViolation returns the oracle (i) finding for one faulted run, or ""
// when the run is fine or not judged here (see the file comment).
func errorClassViolation(in oracleInput) string {
	if in.kind == faultstorage.KindNone || in.result.Success {
		return ""
	}
	d := in.result.Detail
	if code, ok := httpStatusOf(d); ok {
		if code >= 500 {
			return ""
		}
	} else if c, ok := grpcCodeOf(d); ok {
		if slices.Contains(outageCodes, c) {
			return ""
		}
	} else {
		return "" // not a handler answer
	}
	if isLookupFaultMethod(in.method) && isVerdictShapedAnswer(in.result) {
		return "" // oracle (h)
	}
	if verdictAnswerByDesign(in) != nil {
		return ""
	}
	return fmt.Sprintf("ORACLE (i) VIOLATION — a storage fault (%s on %s call %d) answered a non-outage class: %s",
		in.kind, in.method, in.nth, d)
}

// TestErrorClassViolation_Calibration plants each misclassification on a
// hand-built input and pins the cases the oracle must leave alone.
func TestErrorClassViolation_Calibration(t *testing.T) {
	t.Parallel()
	base := oracleInput{op: "REST POST /api/v1/groups/", method: "CreateGroup", nth: 1, kind: faultstorage.KindError}
	for _, tc := range []struct {
		name   string
		kind   faultstorage.FaultKind
		method string
		result opResult
		flag   bool
	}{
		{"500 is an outage", faultstorage.KindError, "", opResult{Detail: "HTTP 500: x"}, false},
		{"503 is an outage", faultstorage.KindError, "", opResult{Detail: "HTTP 503: x"}, false},
		{"gRPC Internal", faultstorage.KindError, "", opResult{Detail: "Internal: x"}, false},
		{"gRPC Unavailable", faultstorage.KindPanic, "", opResult{Detail: "Unavailable: x"}, false},
		{"success is oracle (a)/(c)'s", faultstorage.KindError, "", opResult{Success: true, Detail: "HTTP 200: {}"}, false},
		{"no fault", faultstorage.KindNone, "", opResult{Detail: "HTTP 404: x"}, false},
		{"not a handler answer", faultstorage.KindError, "", opResult{Detail: "core: boom"}, false},
		{"lookup verdict is oracle (h)'s", faultstorage.KindError, "GetSession", opResult{Detail: "HTTP 401: x"}, false},
		{"404 swallows the fault", faultstorage.KindError, "", opResult{Detail: "HTTP 404: not found"}, true},
		{"400 blames the input", faultstorage.KindError, "", opResult{Detail: "HTTP 400: bad"}, true},
		{"409 blames the state", faultstorage.KindEffectThenError, "", opResult{Detail: "HTTP 409: conflict"}, true},
		{"403 on a non-lookup fault", faultstorage.KindError, "", opResult{Detail: "HTTP 403: forbidden"}, true},
		{"gRPC NotFound", faultstorage.KindError, "", opResult{Detail: "NotFound: x"}, true},
		{"gRPC InvalidArgument", faultstorage.KindError, "", opResult{Detail: "InvalidArgument: x"}, true},
		{"gRPC PermissionDenied on a non-lookup fault", faultstorage.KindError, "", opResult{Detail: "PermissionDenied: x"}, true},
	} {
		in := base
		in.kind, in.result = tc.kind, tc.result
		if tc.method != "" {
			in.method = tc.method
		}
		if got := errorClassViolation(in) != ""; got != tc.flag {
			t.Errorf("%s: flagged=%t, want %t (%q)", tc.name, got, tc.flag, errorClassViolation(in))
		}
	}
}

// errorClassReport sorts problems ("<op>|<method or mode>" -> message) against
// the known-open rows; rows in scope with no problem are closed.
func errorClassReport(t *testing.T, problems map[string]string, inScope func(key string) bool) {
	t.Helper()
	hit := make([]bool, len(errorClassKnownOpen))
	for _, k := range slices.Sorted(maps.Keys(problems)) {
		i := slices.IndexFunc(errorClassKnownOpen, func(r errorClassKnownRow) bool { return r.matches(k) })
		if i < 0 {
			t.Errorf("%s: %s", k, problems[k])
			continue
		}
		hit[i] = true
		if errorClassKnownOpen[i].byDesign {
			t.Logf("BY-DESIGN (%s) %s: %s", errorClassKnownOpen[i].id, k, problems[k])
			continue
		}
		t.Logf("KNOWN-OPEN[%s] %s: %s", errorClassKnownOpen[i].id, k, problems[k])
	}
	for i, r := range errorClassKnownOpen {
		switch {
		case hit[i] || !inScope(r.op+"|"+r.what):
		case r.byDesign:
			t.Errorf("stale by-design row %s|%s (%s): it no longer matches any answer", r.op, r.what, r.id)
		default:
			guardrules.KnownFindingClosed(t, r.id, r.op+"|"+r.what)
		}
	}
}

func errorClassSweepWorlds(t *testing.T) (ref, w *faultWorld) {
	t.Helper()
	ref = buildReusableFaultWorld(t, nil)
	ref.keepEncryptionAcrossResets(t)
	w = buildReusableFaultWorld(t, nil)
	w.keepEncryptionAcrossResets(t)
	return ref, w
}

// errorClassSweepPerFamily bounds the storage-fault sweep in a default run
// (about one second per target); KEYORIX_ERROR_CLASS_FULL=1 sweeps every target.
const errorClassSweepPerFamily = 3

// TestErrorClassOracle_StorageFaults drives KindError at the first call of
// every storage method each target op makes, and judges the answer.
func TestErrorClassOracle_StorageFaults(t *testing.T) {
	perFamily := errorClassSweepPerFamily
	if os.Getenv("KEYORIX_ERROR_CLASS_FULL") == "1" {
		perFamily = 0
	}
	targets := errorClassTargets(perFamily)
	if len(targets) < 3 {
		t.Fatalf("only %d error-class targets in opCatalog", len(targets))
	}
	ref, w := errorClassSweepWorlds(t)
	problems := map[string]string{}
	judged := 0
	for _, key := range targets {
		op := opCatalog[slices.IndexFunc(opCatalog, func(o operation) bool { return o.Key == key })]
		counts := probeExecuteCalls(t, w, op)
		observed := 0
		for _, m := range slices.Sorted(maps.Keys(counts)) {
			in, out, why := driveFaultCaseIn(t, ref, w, key, m, 1, faultstorage.KindError)
			if out != driveObserved {
				t.Logf("%s|%s: %s: %s", key, m, out, why)
				continue
			}
			observed++
			if msg := errorClassViolation(in); msg != "" {
				problems[key+"|"+m] = msg
			}
		}
		if observed == 0 {
			t.Errorf("%s: no faulted case reached the oracle (%d methods called)", key, len(counts))
		}
		judged += observed
	}
	t.Logf("SWEEP error-class: %d targets, %d faulted cases judged, %d problems", len(targets), judged, len(problems))
	errorClassReport(t, problems, func(k string) bool {
		op, rest, _ := strings.Cut(k, "|")
		return !strings.HasPrefix(rest, errorClassModeSuffix) && (op == "*" || slices.Contains(targets, op))
	})
}

// errorClassModeSuffix marks the no-fault rows' keys ("<op>|mode:<name>").
const errorClassModeSuffix = "mode:"

// errorClassMode is one no-fault rewrite of a target op's own request(s).
type errorClassMode struct {
	name string
	// rest rewrites the request in place; it returns false when the mode does
	// not apply to it (no body to malform).
	rest      func(r *http.Request, lowToken string) bool
	restOK    func(code int) bool
	grpcCtx   func(lowToken string) context.Context // nil: the mode has no gRPC form
	grpcWant  codes.Code
	wantLabel string
}

var errorClassModes = []errorClassMode{
	{
		name:     "no-credential",
		rest:     func(r *http.Request, _ string) bool { r.Header.Del("Authorization"); return true },
		restOK:   func(code int) bool { return code == http.StatusUnauthorized },
		grpcCtx:  func(string) context.Context { return context.Background() },
		grpcWant: codes.Unauthenticated, wantLabel: "401 / Unauthenticated",
	},
	{
		name:   "no-privilege",
		rest:   func(r *http.Request, low string) bool { r.Header.Set("Authorization", "Bearer "+low); return true },
		restOK: func(code int) bool { return code == http.StatusForbidden },
		grpcCtx: func(low string) context.Context {
			return metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+low))
		},
		grpcWant: codes.PermissionDenied, wantLabel: "403 / PermissionDenied",
	},
	{
		name: "malformed-body",
		rest: func(r *http.Request, _ string) bool {
			if r.Body == nil || r.ContentLength == 0 {
				return false
			}
			r.Body, r.ContentLength, r.GetBody = io.NopCloser(strings.NewReader(`{"`)), 2, nil
			return true
		},
		restOK: func(code int) bool {
			return code/100 == 4 && code != http.StatusUnauthorized && code != http.StatusForbidden && code != http.StatusNotFound
		},
		wantLabel: "4xx other than 401/403/404",
	},
}

// rewriteTransport applies a mode to every request it carries and records the
// answers' status codes.
type rewriteTransport struct {
	base    http.RoundTripper
	rewrite func(*http.Request) bool
	mu      sync.Mutex
	codes   []int
	skipped int
}

func (rt *rewriteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	if !rt.rewrite(r) {
		rt.mu.Lock()
		rt.skipped++
		rt.mu.Unlock()
		return rt.base.RoundTrip(r)
	}
	resp, err := rt.base.RoundTrip(r)
	if err == nil {
		rt.mu.Lock()
		rt.codes = append(rt.codes, resp.StatusCode)
		rt.mu.Unlock()
	}
	return resp, err
}

const errorClassProbePassword = "Pr0be-Passphrase-2026!"

// lowPrivilegeToken creates an active user with no role and returns a session
// token for it.
func lowPrivilegeToken(ctx context.Context, w *faultWorld) (string, error) {
	if _, err := w.core.CreateUser(ctx, &core.CreateUserRequest{
		Username: "classprobe", Email: "classprobe@example.com", DisplayName: "Class Probe", Password: errorClassProbePassword,
	}); err != nil {
		return "", err
	}
	s, _, err := w.core.Login(ctx, &core.LoginRequest{Username: "classprobe", Password: errorClassProbePassword})
	if err != nil {
		return "", err
	}
	return s.SessionToken, nil
}

// errorClassProbe runs op once with no fault and mode applied to its Execute
// requests, and returns the problem, "" for none, or applies=false when the
// mode has no form for this op.
func errorClassProbe(t *testing.T, w *faultWorld, op operation, mode errorClassMode) (problem string, applies bool) {
	t.Helper()
	ctx := context.Background()
	w.resetForReuse(t, nil)
	var state any
	if op.Setup != nil {
		var err error
		if state, err = op.Setup(ctx, w); err != nil {
			t.Fatalf("op %q: setup: %v", op.Key, err)
		}
	}
	low, err := lowPrivilegeToken(ctx, w)
	if err != nil {
		t.Fatalf("op %q: low-privilege user: %v", op.Key, err)
	}
	if strings.HasPrefix(op.Key, "GRPC ") {
		if mode.grpcCtx == nil {
			return "", false
		}
		saved := w.grpcCtx
		w.grpcCtx = mode.grpcCtx(low)
		res, err := op.Execute(ctx, w, state)
		w.grpcCtx = saved
		if err != nil {
			t.Fatalf("op %q: execute: %v", op.Key, err)
		}
		if c, ok := grpcCodeOf(res.Detail); res.Success || !ok || c != mode.grpcWant {
			return fmt.Sprintf("want %s, got %s", mode.wantLabel, res.Detail), true
		}
		return "", true
	}
	base := w.httpClient.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	rt := &rewriteTransport{base: base, rewrite: func(r *http.Request) bool { return mode.rest(r, low) }}
	w.httpClient.Transport = rt
	res, err := op.Execute(ctx, w, state)
	w.httpClient.Transport = base
	if err != nil {
		t.Fatalf("op %q: execute: %v", op.Key, err)
	}
	if len(rt.codes) == 0 {
		return "", false
	}
	for _, c := range rt.codes {
		if !mode.restOK(c) {
			return fmt.Sprintf("want %s, got %s", mode.wantLabel, res.Detail), true
		}
	}
	return "", true
}

// TestErrorClassOracle_RequestClasses runs every target op once per mode with
// no fault armed.
func TestErrorClassOracle_RequestClasses(t *testing.T) {
	targets := errorClassTargets(0)
	_, w := errorClassSweepWorlds(t)
	problems := map[string]string{}
	applied := map[string]int{}
	for _, key := range targets {
		op := opCatalog[slices.IndexFunc(opCatalog, func(o operation) bool { return o.Key == key })]
		for _, mode := range errorClassModes {
			p, ok := errorClassProbe(t, w, op, mode)
			if !ok {
				continue
			}
			applied[mode.name]++
			if p != "" {
				problems[key+"|"+errorClassModeSuffix+mode.name] = p
			}
		}
	}
	for _, mode := range errorClassModes {
		if applied[mode.name] < 3 {
			t.Errorf("mode %s applied to only %d targets", mode.name, applied[mode.name])
		}
	}
	t.Logf("SWEEP request classes: %d targets, applied %v, %d problems", len(targets), applied, len(problems))
	errorClassReport(t, problems, func(k string) bool {
		op, rest, _ := strings.Cut(k, "|")
		return strings.HasPrefix(rest, errorClassModeSuffix) && (op == "*" || slices.Contains(targets, op))
	})
}

// TestErrorClassModes_Calibration plants a handler that ignores credentials and
// crashes on bad JSON, and checks each mode's verdict on it and on a correct one.
func TestErrorClassModes_Calibration(t *testing.T) {
	t.Parallel()
	wrong := map[string]int{"no-credential": http.StatusOK, "no-privilege": http.StatusOK, "malformed-body": http.StatusInternalServerError}
	right := map[string]int{"no-credential": http.StatusUnauthorized, "no-privilege": http.StatusForbidden, "malformed-body": http.StatusBadRequest}
	for _, mode := range errorClassModes {
		if mode.restOK(wrong[mode.name]) {
			t.Errorf("%s accepted the planted %d", mode.name, wrong[mode.name])
		}
		if !mode.restOK(right[mode.name]) {
			t.Errorf("%s refused the correct %d", mode.name, right[mode.name])
		}
		if mode.restOK(http.StatusNotFound) {
			t.Errorf("%s accepted 404", mode.name)
		}
	}
	rt := &rewriteTransport{base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
	}), rewrite: func(r *http.Request) bool { return errorClassModes[0].rest(r, "") }}
	req, _ := http.NewRequest(http.MethodGet, "http://x/", nil)
	req.Header.Set("Authorization", "Bearer admin")
	if _, err := rt.RoundTrip(req); err != nil || len(rt.codes) != 1 || req.Header.Get("Authorization") == "" {
		t.Errorf("rewriteTransport: codes %v, err %v, caller's request changed: %t", rt.codes, err, req.Header.Get("Authorization") == "")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
