package http

// openapi_status_parity_test.go — the OPPOSITE direction of FuzzOpenAPIStateful's status
// checks (OPENAPI-PARITY-TAILS-1 item 3). The fuzzer's oracle 2 fails an undeclared 2xx and
// oracle 1 an undeclared 5xx; oracle 6 only lists undeclared 4xx. This guard adds:
//
//   - UNDECLARED 4xx: a probe got a 4xx the operation's responses (exact code, `4XX` or
//     `default`) do not declare, so a client generated from the spec has no type for it.
//   - UNANSWERED SUCCESS: the operation declares a 2xx that no probe ever got back, so a
//     client waits for a status the handler does not send (the addSecretVersionComment 200
//     versus 201 drift was this).
//
// Evidence is a deterministic census (osObserveStatuses): the error probes of oracle 6 for
// every operation, plus seeded valid-request rounds as the global admin and one round per other
// principal. Both lists are SHRINK-ONLY against testdata/openapi_status_parity_baseline.tsv: a
// finding that is not a row fails, and a row whose gap was closed in the spec fails until it is
// deleted.
//
// Does NOT verify: that an UNANSWERED row means the handler can never send the status. The census
// only drives what the generic request builder can reach (a 201 behind an external IdP or a
// state the builder cannot set up stays "unanswered" here). A row therefore says "no probe
// reached it", and the way to close one is to declare the right status or to make a probe reach
// it, never to widen the file.
//
// The guard reports through guardrules.Rollout: report-only on pull_request and merge_group until
// its docs/guard-rollout.d row is deleted (docs/guard-rollout-contract.md).

import (
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/guardrules"
)

const (
	osParityUndeclared4xx = "undeclared-4xx"
	osParityUnanswered    = "unanswered-success"
)

var osParityBaselineFile = filepath.Join("testdata", "openapi_status_parity_baseline.tsv")

// osParityFinding is one (kind, operationId, status) row; status is "2XX" for a declared range.
type osParityFinding struct{ kind, op, status string }

func (f osParityFinding) String() string { return f.kind + "\t" + f.op + "\t" + f.status }

// osDeclaredKeys returns the response keys an operation declares ("200", "4XX", "default"...).
func osDeclaredKeys(o *osOp) []string {
	if o.op.Responses == nil {
		return nil
	}
	keys := make([]string, 0, len(o.op.Responses.Map()))
	for k := range o.op.Responses.Map() {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// osStatusParityDiff compares one operation's declared response keys with the status codes the
// census observed for it and returns the undeclared 4xx codes and the declared success keys no
// probe got back.
func osStatusParityDiff(declared []string, observed map[int]bool) (undeclared4xx []int, unanswered []string) {
	covers := func(code int) bool {
		for _, k := range declared {
			if k == strconv.Itoa(code) || k == "default" || k == fmt.Sprintf("%dXX", code/100) {
				return true
			}
		}
		return false
	}
	for code := range observed {
		if code >= 400 && code < 500 && !covers(code) {
			undeclared4xx = append(undeclared4xx, code)
		}
	}
	sort.Ints(undeclared4xx)
	// A success status counts as unanswered only for an operation the census PROVED reachable
	// (at least one 2xx came back). An operation with no 2xx at all is the census failing to
	// reach it (external IdP, state the request builder cannot set up), which says nothing about
	// the handler; reporting it would make every new operation a false positive.
	reached := false
	for code := range observed {
		if osIs2xx(code) {
			reached = true
		}
	}
	if !reached {
		return undeclared4xx, nil
	}
	for _, k := range declared {
		if n, err := strconv.Atoi(k); err == nil && osIs2xx(n) && !observed[n] {
			unanswered = append(unanswered, k)
		}
	}
	return undeclared4xx, unanswered
}

// osParityFindings runs osStatusParityDiff over every operation.
func osParityFindings(ops []osOp, observed map[string]map[int]bool) []osParityFinding {
	var out []osParityFinding
	for i := range ops {
		o := &ops[i]
		und, una := osStatusParityDiff(osDeclaredKeys(o), observed[o.opID])
		for _, c := range und {
			out = append(out, osParityFinding{osParityUndeclared4xx, o.opID, strconv.Itoa(c)})
		}
		for _, k := range una {
			out = append(out, osParityFinding{osParityUnanswered, o.opID, k})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// osCheckStatusParity reports every finding that is not a baseline row and every baseline row
// whose gap the spec has since closed. A row for an operation the spec no longer has is stale too.
func osCheckStatusParity(g testing.TB, ops []osOp, findings []osParityFinding, baseline map[osParityFinding]bool) {
	g.Helper()
	for _, f := range findings {
		if !baseline[f] {
			switch f.kind {
			case osParityUndeclared4xx:
				g.Errorf("STATUS PARITY: operation %s answered %s, which openapi.yaml does not declare for it; declare it (or fix the handler) — do not add a baseline row", f.op, f.status)
			default:
				g.Errorf("STATUS PARITY: operation %s declares success status %s but no probe got it back; fix the spec (or the handler) — do not add a baseline row", f.op, f.status)
			}
		}
	}
	byOp := map[string]*osOp{}
	for i := range ops {
		byOp[ops[i].opID] = &ops[i]
	}
	rows := make([]osParityFinding, 0, len(baseline))
	for f := range baseline {
		rows = append(rows, f)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].String() < rows[j].String() })
	for _, f := range rows {
		o := byOp[f.op]
		if o == nil {
			g.Errorf("STATUS PARITY: baseline row %q names an operation the spec no longer has; delete the row (the list can only shrink)", f.String())
			continue
		}
		declared := false
		for _, k := range osDeclaredKeys(o) {
			if k == f.status {
				declared = true
			}
		}
		// A row is closed once the gap is: a 4xx that is now declared, or a success status the
		// spec no longer declares. (A row whose finding is simply not seen this run is NOT
		// stale: census reach is the thing under test, not a clock.)
		switch f.kind {
		case osParityUndeclared4xx:
			if n, err := strconv.Atoi(f.status); err == nil && osDeclaresStatus(o, n) {
				g.Errorf("STATUS PARITY: baseline row %q is closed (the spec now declares it); delete the row (the list can only shrink)", f.String())
			}
		case osParityUnanswered:
			if !declared {
				g.Errorf("STATUS PARITY: baseline row %q is closed (the spec no longer declares it); delete the row (the list can only shrink)", f.String())
			}
		}
	}
}

// osReadParityBaseline reads testdata/openapi_status_parity_baseline.tsv: `kind<TAB>op<TAB>status`,
// one per line, `#` comments allowed.
func osReadParityBaseline(t testing.TB) map[osParityFinding]bool {
	t.Helper()
	data, err := os.ReadFile(osParityBaselineFile)
	if err != nil {
		t.Fatalf("read %s: %v", osParityBaselineFile, err)
	}
	out := map[osParityFinding]bool{}
	for n, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 3 || (f[0] != osParityUndeclared4xx && f[0] != osParityUnanswered) {
			t.Fatalf("%s:%d: want `%s|%s<TAB>operationId<TAB>status`, got %q", osParityBaselineFile, n+1, osParityUndeclared4xx, osParityUnanswered, line)
		}
		row := osParityFinding{f[0], f[1], f[2]}
		if out[row] {
			t.Fatalf("%s:%d: duplicate row %q", osParityBaselineFile, n+1, line)
		}
		out[row] = true
	}
	return out
}

// osMethodRank orders a census round so creates run before reads and deletes come last.
func osMethodRank(m string) int {
	switch m {
	case "POST":
		return 0
	case "PUT", "PATCH":
		return 1
	case "GET":
		return 2
	}
	return 3
}

// osRequestTargetsOperation reports whether the built request still addresses the operation's
// path template. A boundary-mode round substitutes an empty string for a string path parameter,
// which leaves an empty path segment ("/auth/setup/"): no route matches it, the router answers
// 404, and that status belongs to no operation, so it must not be charged to the operation's
// spec. Which operation hits this depends on the seeded byte stream, so it moves whenever the
// operation list changes. A 404 the handler itself writes for a well-formed path still counts.
func osRequestTargetsOperation(o *osOp, req *http.Request) bool {
	p := req.URL.EscapedPath()
	if strings.Contains(p, "//") {
		return false
	}
	return strings.HasSuffix(p, "/") == strings.HasSuffix(o.tmpl, "/")
}

// osObserveStatuses is the deterministic census: operationId -> status codes answered.
func osObserveStatuses(t *testing.T, w *osWorld) map[string]map[int]bool {
	t.Helper()
	observed := map[string]map[int]bool{}
	record := func(o *osOp, code int) {
		if observed[o.opID] == nil {
			observed[o.opID] = map[int]bool{}
		}
		observed[o.opID][code] = true
	}

	for i := range osOps {
		o := &osOps[i]
		for _, req := range w.osErrorProbes(o) {
			record(o, osExec(w, req).Code)
		}
	}

	order := make([]int, len(osOps))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		return osMethodRank(osOps[order[a]].method) < osMethodRank(osOps[order[b]].method)
	})
	round := func(seed int64, princ, mode int) {
		prng := rand.New(rand.NewSource(seed))
		prog := make([]byte, 5+8192)
		for i := 5; i < len(prog); i++ {
			prog[i] = byte(prng.Intn(256))
		}
		rd := &osReader{b: prog}
		feat := osSelectFeatures(rd, false)
		st := w.newStateF(feat)
		for _, idx := range order {
			o := &osOps[idx]
			req := w.osBuildRequest(st, o, princ, mode, rd)
			targetID := osPrimaryTargetID(o, req)
			rec := osExec(w, req)
			if osRequestTargetsOperation(o, req) {
				record(o, rec.Code)
			}
			osBindResponse(st, o, rec, targetID)
		}
	}
	for seed := int64(1); seed <= 3; seed++ {
		round(seed, osPrincGlobalAdmin, 0)
	}
	round(4, osPrincGlobalAdmin, 1)
	for _, princ := range []int{osPrincProjAdminA, osPrincViewer, osPrincNoRole, osPrincAnon, osPrincGarbage, osPrincMachine, osPrincExpired} {
		round(int64(10+princ), princ, 0)
	}
	return observed
}

// TestOpenAPIStatusParity is the guard over the real router and the real spec.
func TestOpenAPIStatusParity(t *testing.T) {
	g := guardrules.Rollout(t)
	osLoadSpec(t)
	w := osBuildWorld(t)

	findings := osParityFindings(osOps, osObserveStatuses(t, w))
	for _, f := range findings {
		t.Logf("PARITY-FINDING\t%s", f)
	}
	t.Logf("status parity census: %d operations, %d findings (baseline rows %d)", len(osOps), len(findings), len(osReadParityBaseline(t)))
	osCheckStatusParity(g, osOps, findings, osReadParityBaseline(t))
}

// TestOpenAPIStatusParity_Calibration watches both directions go red on a known-bad input and
// stay green on a known-good one, on the pure comparator and on the real spec's operations.
func TestOpenAPIStatusParity_Calibration(t *testing.T) {
	t.Run("comparator", func(t *testing.T) {
		cases := []struct {
			name         string
			declared     []string
			observed     map[int]bool
			wantUndecl   []int
			wantUnanswer []string
		}{
			{"green: everything declared and answered", []string{"200", "404"}, map[int]bool{200: true, 404: true}, nil, nil},
			{"red: undeclared 404", []string{"200"}, map[int]bool{200: true, 404: true}, []int{404}, nil},
			{"red: declared 202 never answered while 200 is", []string{"200", "202"}, map[int]bool{200: true}, nil, []string{"202"}},
			{"green: no 2xx reached at all says nothing about the handler", []string{"201", "400"}, map[int]bool{400: true}, nil, nil},
			{"red: handler answers 200 where the spec says 201", []string{"201"}, map[int]bool{200: true}, nil, []string{"201"}},
			{"red: spec says 201 and 200 is not declared (the addSecretVersionComment shape)", []string{"201", "400"}, map[int]bool{200: true, 400: true}, nil, []string{"201"}},
			{"green: default covers any 4xx", []string{"200", "default"}, map[int]bool{200: true, 409: true}, nil, nil},
			{"green: 4XX range covers 422", []string{"200", "4XX"}, map[int]bool{200: true, 422: true}, nil, nil},
			{"green: undeclared 5xx and 2xx are other oracles' job", []string{"200"}, map[int]bool{200: true, 204: true, 500: true}, nil, nil},
			{"green: a declared error status nobody hit is fine", []string{"200", "403"}, map[int]bool{200: true}, nil, nil},
			{"green: a 2XX range is satisfied by any 2xx", []string{"2XX"}, map[int]bool{200: true}, nil, nil},
		}
		for _, c := range cases {
			und, una := osStatusParityDiff(c.declared, c.observed)
			if fmt.Sprint(und) != fmt.Sprint(c.wantUndecl) || fmt.Sprint(una) != fmt.Sprint(c.wantUnanswer) {
				t.Errorf("%s: got undeclared4xx=%v unanswered=%v, want %v / %v", c.name, und, una, c.wantUndecl, c.wantUnanswer)
			}
		}
	})

	// Real operations: take the first one that declares a success status and a 4xx.
	var o *osOp
	osLoadSpec(t)
	for i := range osOps {
		und, _ := osStatusParityDiff(osDeclaredKeys(&osOps[i]), map[int]bool{499: true})
		if len(und) == 1 && len(osDeclaredKeys(&osOps[i])) > 1 {
			o = &osOps[i]
			break
		}
	}
	if o == nil {
		t.Fatal("no operation without a 499 response to calibrate on")
	}
	rec := &parityRecorderTB{TB: t}
	t.Run("a new undeclared 4xx fails the guard", func(t *testing.T) {
		osCheckStatusParity(rec, osOps, []osParityFinding{{osParityUndeclared4xx, o.opID, "499"}}, map[osParityFinding]bool{})
		if len(rec.errs) != 1 || !strings.Contains(rec.errs[0], "does not declare") {
			t.Fatalf("want exactly one undeclared-4xx report, got %v", rec.errs)
		}
	})
	t.Run("a baselined finding passes", func(t *testing.T) {
		rec := &parityRecorderTB{TB: t}
		f := osParityFinding{osParityUndeclared4xx, o.opID, "499"}
		osCheckStatusParity(rec, osOps, []osParityFinding{f}, map[osParityFinding]bool{f: true})
		if len(rec.errs) != 0 {
			t.Fatalf("a baselined finding must pass, got %v", rec.errs)
		}
	})
	t.Run("a new unanswered success fails the guard", func(t *testing.T) {
		rec := &parityRecorderTB{TB: t}
		osCheckStatusParity(rec, osOps, []osParityFinding{{osParityUnanswered, o.opID, "201"}}, map[osParityFinding]bool{})
		if len(rec.errs) != 1 || !strings.Contains(rec.errs[0], "no probe got it back") {
			t.Fatalf("want exactly one unanswered-success report, got %v", rec.errs)
		}
	})
	t.Run("a closed baseline row must be deleted", func(t *testing.T) {
		rec := &parityRecorderTB{TB: t}
		// the spec declares o's first declared status, so an undeclared-4xx row for a code it
		// declares is closed; a row for a status it never declares is closed on the success side.
		var declared4xx string
		for _, k := range osDeclaredKeys(o) {
			if n, err := strconv.Atoi(k); err == nil && n >= 400 && n < 500 {
				declared4xx = k
			}
		}
		rows := map[osParityFinding]bool{{osParityUnanswered, o.opID, "299"}: true, {osParityUndeclared4xx, "noSuchOperation", "404"}: true}
		want := 2
		if declared4xx != "" {
			rows[osParityFinding{osParityUndeclared4xx, o.opID, declared4xx}] = true
			want = 3
		}
		osCheckStatusParity(rec, osOps, nil, rows)
		if len(rec.errs) != want {
			t.Fatalf("want %d stale-row reports, got %d: %v", want, len(rec.errs), rec.errs)
		}
	})
}

// parityRecorderTB collects Errorf calls instead of failing the test.
type parityRecorderTB struct {
	testing.TB
	errs []string
}

func (r *parityRecorderTB) Errorf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}

// TestOpenAPIStatusParity_EmptySegmentIsNotTheOperation pins osRequestTargetsOperation: the
// boundary round's empty path parameter ("/auth/setup/") reaches no route, so its router 404
// is not a status of the operation; a well-formed path still is.
func TestOpenAPIStatusParity_EmptySegmentIsNotTheOperation(t *testing.T) {
	setup := &osOp{method: "GET", tmpl: "/auth/setup/{token}"}
	nested := &osOp{method: "GET", tmpl: "/api/v1/groups/{id}/members"}
	for _, c := range []struct {
		name string
		op   *osOp
		path string
		want bool
	}{
		{"well-formed", setup, "/auth/setup/v7", true},
		{"empty trailing parameter", setup, "/auth/setup/", false},
		{"empty inner parameter", nested, "/api/v1/groups//members", false},
		{"escaped slash stays one segment", setup, "/auth/setup/a%2Fb", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, c.path, nil)
			if got := osRequestTargetsOperation(c.op, req); got != c.want {
				t.Fatalf("osRequestTargetsOperation(%q, %q) = %v, want %v", c.op.tmpl, c.path, got, c.want)
			}
		})
	}
}
