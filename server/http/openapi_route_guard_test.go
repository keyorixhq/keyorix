package http

// Route/spec parity guard (OPENAPI-GUARD-1).
//
// Rule: an HTTP API that is not described in server/http/handlers/openapi.yaml
// must not exist. The spec feeds the contract tests, the stateful fuzzer and
// the external scanners, so an operation missing from it is also untested by
// all of them.
//
// Oracle: the set of (METHOD, normalized path) pairs the REAL router registers
// (chi.Walk over the router NewRouter returns, built the way the canary route
// sweep builds it) must equal the set of operations in openapi.yaml, except for
//
//   - openapi_pending.tsv: routes still to be documented. The list may only
//     shrink: pendingMax (PENDING_MAX) must equal its line count, so adding a
//     line fails, and deleting one forces the constant down with it.
//   - openapi_exempt.d/: routes that are deliberately not in the spec, one file
//     per route holding one reasoned line (permanent). One file per entry so two
//     PRs never edit the same list (TestNoNewSingleFileAllowlist).
//
// What this does NOT check: request and response schemas, parameters and status
// codes are not compared with handler code; the stateful fuzzer and the contract
// tests do that for the operations this guard makes sure exist.
// See docs/fuzzing/openapi-route-rule.md.

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	yaml "go.yaml.in/yaml/v4"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// pendingMax is PENDING_MAX: the number of lines in openapi_pending.tsv. It is a
// ratchet: lower it in the same commit that deletes pending lines, never raise it.
const pendingMax = 48

const (
	ogPendingFile = "openapi_pending.tsv"
	ogExemptFile  = "openapi_exempt.d"
	ogSpecFile    = "handlers/openapi.yaml"
	ogMinReason   = 20
)

// ogPathParam matches a chi ({id}, {name:[a-z]+}) or OpenAPI ({id}) path parameter.
var ogPathParam = regexp.MustCompile(`\{[^}]*\}`)

// ogNormalize maps a chi pattern or a spec path to the comparison key: path
// parameters become {}, and the trailing slash chi reports for a sub-router's
// root ("/api/v1/secrets/" for r.Route("/secrets") + Get("/")) is dropped, since
// the spec writes that operation as "/api/v1/secrets".
func ogNormalize(p string) string {
	p = strings.ReplaceAll(p, "/*/", "/")
	p = ogPathParam.ReplaceAllString(p, "{}")
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	return p
}

// ogRoute is one (method, normalized path) pair; String is the TSV/route key.
type ogRoute struct{ Method, Path string }

func (r ogRoute) String() string { return r.Method + " " + r.Path }

// ogNotAPI lists router registrations that are not API routes. Every entry needs
// a reason; a non-optional entry that matches nothing is reported as stale.
var ogNotAPI = []struct {
	match    func(r ogRoute) bool
	desc     string
	reason   string
	optional bool
}{
	{func(r ogRoute) bool { return ogStaticOnly(r, "/assets/") }, "GET,HEAD /assets/*", "embedded web UI static assets (registerWebUI), not an API", false},
	{func(r ogRoute) bool { return ogStaticOnly(r, "/static/") }, "GET,HEAD /static/*", "embedded web UI static assets (registerWebUI), not an API", false},
	{func(r ogRoute) bool { return ogStaticOnly(r, "/fonts/") }, "GET,HEAD /fonts/*", "embedded web UI self-hosted fonts (registerWebUI), not an API", false},
	{func(r ogRoute) bool { return ogStaticFile(r, "/favicon.ico") }, "GET,HEAD /favicon.ico", "embedded web UI icon file", false},
	{func(r ogRoute) bool { return ogStaticFile(r, "/favicon.svg") }, "GET,HEAD /favicon.svg", "embedded web UI icon file", false},
	{func(r ogRoute) bool { return ogStaticFile(r, "/manifest.json") }, "GET,HEAD /manifest.json", "embedded web UI manifest file", false},
	{func(r ogRoute) bool { return ogStaticFile(r, "/sw.js") }, "GET,HEAD /sw.js", "embedded web UI service-worker file", false},
	{func(r ogRoute) bool { return r.Method == "GET" && r.Path == "/openapi.yaml" }, "GET /openapi.yaml", "serves the spec file itself; registered only when the docs endpoints are enabled", true},
	{func(r ogRoute) bool { return strings.HasPrefix(r.Path, "/swagger/") || r.Path == "/swagger" }, "/swagger/*", "mounted swagger UI subrouter; registered only when swagger is enabled", true},
}

func ogStaticOnly(r ogRoute, prefix string) bool {
	return (r.Method == "GET" || r.Method == "HEAD") && strings.HasPrefix(r.Path, prefix)
}

func ogStaticFile(r ogRoute, path string) bool {
	return (r.Method == "GET" || r.Method == "HEAD") && r.Path == path
}

// ogRouterRoutes enumerates the live router. Routes registered for every method
// (r.Handle) are expanded to the methods the spec lists for that path; with none
// listed they stay as one "ANY <path>" route so the gap is visible. The second
// result lists the non-API registrations that were excluded, with their reasons.
func ogRouterRoutes(t testing.TB, specOps map[ogRoute]bool) (routes []ogRoute, excluded []string) {
	t.Helper()
	c := core.NewKeyorixCore(store.NewLocalStorage(nil))
	h, err := NewRouter(&config.Config{}, c)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	walkable, ok := h.(chi.Routes)
	if !ok {
		t.Fatalf("router %T does not expose chi.Routes; cannot enumerate", h)
	}
	byPath := map[string]map[string]bool{}
	err = chi.Walk(walkable, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		p := ogNormalize(route)
		if byPath[p] == nil {
			byPath[p] = map[string]bool{}
		}
		byPath[p][method] = true
		return nil
	})
	if err != nil {
		t.Fatalf("chi.Walk: %v", err)
	}
	if len(byPath) < 100 {
		t.Fatalf("suspiciously few router paths (%d): the enumeration is vacuous", len(byPath))
	}
	used := make([]bool, len(ogNotAPI))
	for p, methods := range byPath {
		if ogIsAnyMethod(methods) {
			expanded := false
			for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} {
				if specOps[ogRoute{m, p}] {
					routes = append(routes, ogRoute{m, p})
					expanded = true
				}
			}
			if !expanded {
				routes = append(routes, ogRoute{"ANY", p})
			}
			continue
		}
		for m := range methods {
			r := ogRoute{m, p}
			skip := false
			for i, ex := range ogNotAPI {
				if ex.match(r) {
					used[i] = true
					excluded = append(excluded, fmt.Sprintf("%s (%s)", r, ex.reason))
					skip = true
					break
				}
			}
			if !skip {
				routes = append(routes, r)
			}
		}
	}
	for i, ex := range ogNotAPI {
		if !used[i] && !ex.optional {
			t.Errorf("non-API exclusion %q no longer matches any router registration: delete it from ogNotAPI", ex.desc)
		}
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].String() < routes[j].String() })
	sort.Strings(excluded)
	return routes, excluded
}

// ogIsAnyMethod reports whether a path was registered with r.Handle (every method).
func ogIsAnyMethod(methods map[string]bool) bool {
	for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		if !methods[m] {
			return false
		}
	}
	return len(methods) >= 8
}

var ogHTTPMethods = map[string]string{
	"get": "GET", "put": "PUT", "post": "POST", "delete": "DELETE",
	"options": "OPTIONS", "head": "HEAD", "patch": "PATCH", "trace": "TRACE",
}

// ogOperation is one parsed spec operation with the fields the well-formedness
// assertions need.
type ogOperation struct {
	Route       ogRoute
	SpecPath    string
	OperationID string
	HasResp     bool
	HasSecurity bool
}

// ogParseSpec reads openapi.yaml and returns its operations in file order of
// the sorted route key, plus structural problems (two spec paths that collapse to
// the same normalized path).
func ogParseSpec(t testing.TB) (ops []ogOperation, problems []string) {
	t.Helper()
	b, err := os.ReadFile(filepath.FromSlash(ogSpecFile))
	if err != nil {
		t.Fatalf("read %s: %v", ogSpecFile, err)
	}
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatalf("parse %s: %v", ogSpecFile, err)
	}
	if len(doc.Paths) == 0 {
		t.Fatalf("%s has no paths: the parse is vacuous", ogSpecFile)
	}
	owner := map[string]string{}
	for sp, item := range doc.Paths {
		np := ogNormalize(sp)
		if prev, dup := owner[np]; dup {
			problems = append(problems, fmt.Sprintf("spec paths %q and %q normalize to the same path %q", prev, sp, np))
		}
		owner[np] = sp
		for key, val := range item {
			m, isMethod := ogHTTPMethods[key]
			if !isMethod {
				continue // parameters, summary, servers, x-* ...
			}
			op := ogOperation{Route: ogRoute{m, np}, SpecPath: sp}
			if body, ok := val.(map[string]any); ok {
				op.OperationID, _ = body["operationId"].(string)
				if resp, ok := body["responses"].(map[string]any); ok && len(resp) > 0 {
					op.HasResp = true
				}
				if sec, ok := body["security"]; ok {
					_, isList := sec.([]any)
					op.HasSecurity = isList
				}
			}
			ops = append(ops, op)
		}
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].Route.String() < ops[j].Route.String() })
	return ops, problems
}

// implicitSecurityMax is the size of ogImplicitSecurity; like pendingMax it may
// only be lowered.
const implicitSecurityMax = 11

// ogImplicitSecurity lists the public operations that predate the explicit
// security statement rule and still carry no `security:` key. Each is public in
// the router today; the fix is `security: []` in openapi.yaml, then delete the
// row and lower implicitSecurityMax. The list may only shrink.
var ogImplicitSecurity = map[string]bool{
	"GET /api/v1/version":       true,
	"GET /auth/setup/{}":        true,
	"GET /health":               true,
	"GET /metrics":              true,
	"POST /auth/login":          true,
	"POST /auth/logout":         true,
	"POST /auth/mfa/verify":     true,
	"POST /auth/password-reset": true,
	"POST /auth/refresh":        true,
	"POST /auth/setup/consume":  true,
	"POST /system/init":         true,
}

// ogWellFormed asserts the per-operation shape so a stub cannot satisfy the guard.
func ogWellFormed(ops []ogOperation, implicit map[string]bool) []string {
	var out []string
	ids := map[string]string{}
	seenImplicit := map[string]bool{}
	for _, op := range ops {
		loc := fmt.Sprintf("%s %s", op.Route.Method, op.SpecPath)
		if implicit[op.Route.String()] {
			seenImplicit[op.Route.String()] = true
			if op.HasSecurity {
				out = append(out, fmt.Sprintf("%s: now has a security statement: delete it from ogImplicitSecurity and lower implicitSecurityMax", loc))
			}
			op.HasSecurity = true // tolerated while listed
		}
		switch {
		case op.OperationID == "":
			out = append(out, loc+": operationId is missing")
		case ids[op.OperationID] != "":
			out = append(out, fmt.Sprintf("%s: operationId %q already used by %s", loc, op.OperationID, ids[op.OperationID]))
		default:
			ids[op.OperationID] = loc
		}
		if !op.HasResp {
			out = append(out, loc+": responses block is missing or empty")
		}
		if !op.HasSecurity {
			out = append(out, loc+": no explicit security statement (use security: [] for a public operation)")
		}
	}
	for k := range implicit {
		if !seenImplicit[k] {
			out = append(out, fmt.Sprintf("ogImplicitSecurity row %q matches no spec operation: delete it and lower implicitSecurityMax", k))
		}
	}
	sort.Strings(out)
	return out
}

// ogList is one parsed TSV list: route -> remaining columns.
type ogList struct {
	file  string
	order []string
	rows  map[string][]string
}

// ogParseList parses a TSV with the route in column 1 and wantCols columns.
func ogParseList(file string, data []byte, wantCols int) (ogList, []string) {
	l := ogList{file: file, rows: map[string][]string{}}
	var problems []string
	for i, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) != wantCols {
			problems = append(problems, fmt.Sprintf("%s:%d: want %d tab-separated columns, got %d", file, i+1, wantCols, len(cols)))
			continue
		}
		key := strings.TrimSpace(cols[0])
		if _, dup := l.rows[key]; dup {
			problems = append(problems, fmt.Sprintf("%s:%d: duplicate line for %q", file, i+1, key))
			continue
		}
		l.rows[key] = cols[1:]
		l.order = append(l.order, key)
	}
	return l, problems
}

// ogCheckParity is the whole oracle as a pure function, so the tests can feed it
// synthetic data. Every message names the route and the line to add or delete.
func ogCheckParity(router []ogRoute, spec map[ogRoute]bool, pending, exempt ogList) []string {
	var out []string
	inRouter := map[string]bool{}
	for _, r := range router {
		inRouter[r.String()] = true
	}
	inSpec := map[string]bool{}
	for r := range spec {
		inSpec[r.String()] = true
	}

	// (a) router route -> spec, pending or exempt
	for _, r := range router {
		k := r.String()
		_, pend := pending.rows[k]
		_, exem := exempt.rows[k]
		switch {
		case inSpec[k] && !pend && !exem:
		case inSpec[k]:
			// reported by the stale check below
		case pend && exem:
			out = append(out, fmt.Sprintf("%s is in both %s and %s: keep it only in the exempt list", k, ogPendingFile, ogExemptFile))
		case pend || exem:
		default:
			out = append(out, fmt.Sprintf("router route %q has no operation in openapi.yaml: document it in server/http/handlers/openapi.yaml (an API that is not in the spec must not exist); a route that must stay out of the spec needs a reasoned line in %s", k, ogExemptFile))
		}
	}
	// (b) spec operation -> router route
	var specKeys []string
	for k := range inSpec {
		specKeys = append(specKeys, k)
	}
	sort.Strings(specKeys)
	for _, k := range specKeys {
		if !inRouter[k] {
			out = append(out, fmt.Sprintf("openapi.yaml documents %q but the router does not register it: remove the operation or register the route", k))
		}
	}
	// (c) stale pending / exempt lines
	for _, l := range []ogList{pending, exempt} {
		for _, k := range l.order {
			switch {
			case !inRouter[k]:
				out = append(out, fmt.Sprintf("%s: line %q is stale, the route no longer exists in the router: delete the line", l.file, k))
			case inSpec[k]:
				out = append(out, fmt.Sprintf("%s: line %q is stale, the route is now in openapi.yaml: delete the line (and lower pendingMax if it is a pending line)", l.file, k))
			}
		}
	}
	// (d) reasons
	for _, k := range pending.order {
		if strings.TrimSpace(pending.rows[k][0]) == "" {
			out = append(out, fmt.Sprintf("%s: line %q has no owner session", pending.file, k))
		}
		if len(strings.TrimSpace(pending.rows[k][1])) < 1 {
			out = append(out, fmt.Sprintf("%s: line %q has no reason", pending.file, k))
		}
	}
	for _, k := range exempt.order {
		if n := len(strings.TrimSpace(exempt.rows[k][0])); n < ogMinReason {
			out = append(out, fmt.Sprintf("%s: line %q has a reason of %d characters, want at least %d", exempt.file, k, n, ogMinReason))
		}
	}
	return out
}

func ogLoadList(t testing.TB, file string, cols int) ogList {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	l, problems := ogParseList(file, b, cols)
	for _, p := range problems {
		t.Error(p)
	}
	return l
}

// ogExemptFileName is the file name a route's exemption must have inside
// openapi_exempt.d: "METHOD /a/{}/b" becomes "METHOD__a__PARAM__b.tsv". The loader
// rejects any other name, so one route cannot sit in two files.
func ogExemptFileName(route string) string {
	s := strings.ReplaceAll(route, "{}", "PARAM")
	s = strings.ReplaceAll(s, " /", "__")
	s = strings.ReplaceAll(s, "/", "__")
	return s + ".tsv"
}

// ogLoadExemptDir reads every *.tsv in dir as one single-row exemption file.
// Other files (a README) are ignored.
func ogLoadExemptDir(t testing.TB, dir string) ogList {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	all := ogList{file: dir, rows: map[string][]string{}}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tsv") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		l, problems := ogParseList(path, b, 2)
		for _, p := range problems {
			t.Error(p)
		}
		if len(l.order) != 1 {
			t.Errorf("%s: want exactly one route line, got %d", path, len(l.order))
			continue
		}
		key := l.order[0]
		if want := ogExemptFileName(key); e.Name() != want {
			t.Errorf("%s: holds route %q, so the file must be named %s", path, key, want)
			continue
		}
		all.rows[key] = l.rows[key]
		all.order = append(all.order, key)
	}
	return all
}

func ogSpecSet(ops []ogOperation) map[ogRoute]bool {
	m := map[ogRoute]bool{}
	for _, op := range ops {
		m[op.Route] = true
	}
	return m
}

func TestRouterMatchesOpenAPI(t *testing.T) {
	ops, structural := ogParseSpec(t)
	for _, p := range structural {
		t.Error(p)
	}
	spec := ogSpecSet(ops)
	routes, excluded := ogRouterRoutes(t, spec)
	pending := ogLoadList(t, ogPendingFile, 3)
	exempt := ogLoadExemptDir(t, ogExemptFile)

	t.Logf("router routes: %d, spec operations: %d, pending: %d, exempt: %d, non-API registrations excluded: %d",
		len(routes), len(spec), len(pending.order), len(exempt.order), len(excluded))
	for _, e := range excluded {
		t.Logf("excluded (not an API route): %s", e)
	}
	for _, p := range ogCheckParity(routes, spec, pending, exempt) {
		t.Error(p)
	}
}

func TestOpenAPIOperationsAreWellFormed(t *testing.T) {
	ops, _ := ogParseSpec(t)
	if len(ops) < 100 {
		t.Fatalf("suspiciously few spec operations (%d): the parse is vacuous", len(ops))
	}
	for _, p := range ogWellFormed(ops, ogImplicitSecurity) {
		t.Error(p)
	}
	if got := len(ogImplicitSecurity); got != implicitSecurityMax {
		t.Errorf("ogImplicitSecurity has %d rows but implicitSecurityMax=%d: the list may only shrink; lower the constant to match (never raise it)", got, implicitSecurityMax)
	}
}

// TestOpenAPIPendingRatchet: openapi_pending.tsv may only shrink. The line count
// must equal pendingMax: a added line fails here, and a deleted line forces the
// constant down in the same commit, so the ceiling never stays loose.
func TestOpenAPIPendingRatchet(t *testing.T) {
	pending := ogLoadList(t, ogPendingFile, 3)
	if got := len(pending.order); got > pendingMax {
		t.Errorf("%s has %d lines, above pendingMax=%d: the pending list may only shrink; document the route in openapi.yaml instead of adding a line", ogPendingFile, got, pendingMax)
	} else if got < pendingMax {
		t.Errorf("%s has %d lines, below pendingMax=%d: lower pendingMax to %d (the ratchet only moves down)", ogPendingFile, got, pendingMax, got)
	}
}

// TestRouterMatchesOpenAPI_DetectsEachFailure feeds the oracle one synthetic
// defect per case and asserts it is named: a guard that cannot fail is not one.
func TestRouterMatchesOpenAPI_DetectsEachFailure(t *testing.T) {
	r := func(m, p string) ogRoute { return ogRoute{m, p} }
	spec := map[ogRoute]bool{r("GET", "/a"): true, r("GET", "/b/{}"): true}
	router := []ogRoute{r("GET", "/a"), r("GET", "/b/{}")}
	list := func(file string, rows ...[]string) ogList {
		l := ogList{file: file, rows: map[string][]string{}}
		for _, row := range rows {
			l.order = append(l.order, row[0])
			l.rows[row[0]] = row[1:]
		}
		return l
	}
	none := func(f string) ogList { return list(f) }
	good := strings.Repeat("r", ogMinReason)

	cases := []struct {
		name    string
		router  []ogRoute
		spec    map[ogRoute]bool
		pending ogList
		exempt  ogList
		want    string // substring of one problem; "" means no problem
	}{
		{"clean", router, spec, none("p"), none("e"), ""},
		{"router route without spec", append([]ogRoute{r("POST", "/new")}, router...), spec, none("p"), none("e"), `router route "POST /new" has no operation`},
		{"spec operation without route", router[:1], spec, none("p"), none("e"), `documents "GET /b/{}" but the router does not register it`},
		{"pending covers a gap", append([]ogRoute{r("POST", "/new")}, router...), spec, list("p", []string{"POST /new", "S-1", "todo"}), none("e"), ""},
		{"exempt covers a gap", append([]ogRoute{r("POST", "/new")}, router...), spec, none("p"), list("e", []string{"POST /new", good}), ""},
		{"stale pending: route gone", router, spec, list("p", []string{"POST /gone", "S-1", "todo"}), none("e"), `"POST /gone" is stale, the route no longer exists`},
		{"stale pending: now in spec", router, spec, list("p", []string{"GET /a", "S-1", "todo"}), none("e"), `"GET /a" is stale, the route is now in openapi.yaml`},
		{"stale exempt: route gone", router, spec, none("p"), list("e", []string{"POST /gone", good}), `"POST /gone" is stale, the route no longer exists`},
		{"stale exempt: now in spec", router, spec, none("p"), list("e", []string{"GET /a", good}), `"GET /a" is stale, the route is now in openapi.yaml`},
		{"exempt reason too short", append([]ogRoute{r("POST", "/new")}, router...), spec, none("p"), list("e", []string{"POST /new", "too short"}), "want at least 20"},
		{"in both lists", append([]ogRoute{r("POST", "/new")}, router...), spec, list("p", []string{"POST /new", "S-1", "todo"}), list("e", []string{"POST /new", good}), "in both"},
		{"pending without owner", append([]ogRoute{r("POST", "/new")}, router...), spec, list("p", []string{"POST /new", " ", "todo"}), none("e"), "no owner session"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ogCheckParity(tc.router, tc.spec, tc.pending, tc.exempt)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("want no problem, got %v", got)
				}
				return
			}
			for _, g := range got {
				if strings.Contains(g, tc.want) {
					return
				}
			}
			t.Fatalf("want a problem containing %q, got %v", tc.want, got)
		})
	}
}

func TestOpenAPIWellFormedness_DetectsEachFailure(t *testing.T) {
	ok := ogOperation{Route: ogRoute{"GET", "/a"}, SpecPath: "/a", OperationID: "a", HasResp: true, HasSecurity: true}
	bare := ogOperation{Route: ok.Route, SpecPath: "/a", OperationID: "a", HasResp: true}
	cases := []struct {
		name     string
		ops      []ogOperation
		implicit map[string]bool
		want     string
	}{
		{"clean", []ogOperation{ok}, nil, ""},
		{"missing operationId", []ogOperation{{Route: ok.Route, SpecPath: "/a", HasResp: true, HasSecurity: true}}, nil, "operationId is missing"},
		{"duplicate operationId", []ogOperation{ok, {Route: ogRoute{"POST", "/a"}, SpecPath: "/a", OperationID: "a", HasResp: true, HasSecurity: true}}, nil, "already used"},
		{"no responses", []ogOperation{{Route: ok.Route, SpecPath: "/a", OperationID: "a", HasSecurity: true}}, nil, "responses block"},
		{"no security statement", []ogOperation{bare}, nil, "no explicit security"},
		{"listed implicit security is tolerated", []ogOperation{bare}, map[string]bool{"GET /a": true}, ""},
		{"implicit row now has a statement", []ogOperation{ok}, map[string]bool{"GET /a": true}, "now has a security statement"},
		{"implicit row matches nothing", []ogOperation{ok}, map[string]bool{"GET /gone": true}, "matches no spec operation"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ogWellFormed(tc.ops, tc.implicit)
			if tc.want == "" && len(got) != 0 {
				t.Fatalf("want clean, got %v", got)
			}
			if tc.want != "" && !strings.Contains(strings.Join(got, "\n"), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, got)
			}
		})
	}
}
