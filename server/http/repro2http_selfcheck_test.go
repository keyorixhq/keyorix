package http

// repro2http_selfcheck_test.go -- the committed echo-canary reproducers, converted
// to sanitised requests and replayed against the in-process router.
//
// The decoding (route index, principal, shape) is the echo harness's own: the entry
// is turned into a request by requestEchoRun.shape / pgShape, then handed to
// scripts/fuzzing/repro2http, which sanitises it. The replay sends the MATERIALISED
// request (markers bound again to the live values of the run), the form an owner
// gets after binding the nuclei variables, and asserts the status class of the fixed
// behaviour. Expectations are pinned by logical route, not by index, so a route
// added elsewhere does not move them. The planted-regression test shows the check
// can fail.
//
// Report only: nothing here reads the whole corpus; it reads the directories named
// below.

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/scripts/fuzzing/repro2http"
)

const (
	selfcheckEchoDir = "testdata/fuzz/FuzzHTTPRequestEchoCanary"
	selfcheckPGDir   = "testdata/fuzz/FuzzHTTPPGRequestEchoCanary"
)

// echoExpect is the status class the fixed behaviour returns, by the logical
// request: "METHOD pattern principal shape".
var echoExpect = map[string]int{
	"POST /api/v1/secrets/ admin 12":    4,
	"pg POST /api/v1/secrets/ admin 19": 4,
	"pg POST /api/v1/folders/ admin 12": 4,

	// The entries pick a route by index modulo the route count, so a PR that adds
	// routes moves them onto other routes; these keys are where the three committed
	// entries land with the agent-lease routes and the issuer-offboarding routes
	// registered.
	"POST /api/v1/roles/{id}/permissions admin 12":                4,
	"pg POST /api/v1/roles/{id}/permissions admin 19":             4,
	"pg POST /api/v1/dynamic-secrets/configs/{id}/issue admin 12": 4,

	// And with POST /auth/setup/describe registered in place of the GET lookup.
	"POST /api/v1/rotation-policies/ admin 12":                         4,
	"pg POST /api/v1/rotation-policies/ admin 19":                      4,
	"pg POST /api/v1/dynamic-secrets/configs/{id}/revoke-all admin 12": 4,
}

func echoSecretRegistry(r *requestEchoRun) map[string]repro2http.Class {
	m := map[string]repro2http.Class{r.adminTok: repro2http.ClassToken, r.outsiderTok: repro2http.ClassToken, r.sHeader.Raw: repro2http.ClassToken}
	for _, c := range []string{r.sBody.Raw, r.sQuery.Raw, r.control.Raw} {
		m[c] = repro2http.ClassKey
	}
	for _, c := range []string{r.mBody.Raw, r.mPath.Raw, r.mQuery.Raw, r.mHeader.Raw, r.controlName.Raw, r.probe.Raw} {
		m[c] = repro2http.ClassCanary
	}
	return m
}

func echoVars(r *requestEchoRun, req *sweepReq) map[repro2http.Class]string {
	tok := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
	return map[repro2http.Class]string{
		repro2http.ClassToken: tok, repro2http.ClassKey: r.sBody.Raw, repro2http.ClassCanary: r.mBody.Raw,
	}
}

// selfcheckOne converts and replays one decoded request on run r. It returns the
// sanitised form (for generation), the status, and the list of failures.
func selfcheckOne(t *testing.T, r *requestEchoRun, rt sweepRoute, ops map[string]bool, name string, e *repro2http.Entry, req *sweepReq, expectKey string) (*repro2http.Sanitised, []string) {
	t.Helper()
	var fails []string
	want, ok := echoExpect[expectKey]
	if !ok {
		return nil, []string{name + ": no pinned expectation for " + expectKey}
	}
	if !repro2http.InSpec(ops, rt.Method, rt.Pattern) {
		fails = append(fails, name+": route is not an operation of openapi.yaml: "+rt.String())
	}
	out, err := (&repro2http.Sanitiser{Secrets: echoSecretRegistry(r)}).Sanitise(repro2http.Request{
		Source: repro2http.Source{Target: "echo", Path: e.Path, SHA256: e.SHA256},
		Method: req.Method, Target: req.Target, Header: req.Header, Body: req.Body, ExpectClass: want,
	})
	if err != nil {
		return nil, append(fails, name+": "+err.Error())
	}
	m, target, h, body, err := out.Materialise(echoVars(r, req))
	if err != nil {
		return out, append(fails, name+": "+err.Error())
	}
	if u, err := url.ParseRequestURI(target); err != nil || u == nil {
		return out, append(fails, name+": materialised target does not parse")
	}
	rec := r.send(&sweepReq{Method: m, Target: target, Header: h, Body: body})
	if rec.Code/100 != want {
		fails = append(fails, name+": status class "+itoa(rec.Code/100)+", want "+itoa(want))
	}
	return out, fails
}

func loadSpecOps(t *testing.T) map[string]bool {
	t.Helper()
	doc, err := os.ReadFile(filepath.Join("handlers", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	ops, err := repro2http.OpenAPIOps(doc)
	if err != nil {
		t.Fatal(err)
	}
	return ops
}

// runEchoSelfCheck replays every entry of the echo directory. regress, when set,
// wraps the router after the prologue (the planted regression).
func runEchoSelfCheck(t *testing.T, regress func(http.Handler) http.Handler) (replayed int, fails []string) {
	t.Helper()
	fx := newRequestEchoFixture(t)
	ops := loadSpecOps(t)
	files, err := filepath.Glob(filepath.Join(selfcheckEchoDir, "*"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no echo reproducers: %v", err)
	}
	// The PostgreSQL variant decodes with the same arguments; its entries are built
	// by pgShape and replayed here on the SQLite fixture (this test needs no
	// database server). The shapes of the two committed entries are rejected in
	// request validation, before storage, so the status does not depend on the
	// backend; the pin says so and the PG job runs the harness itself.
	pgFiles, err := filepath.Glob(filepath.Join(selfcheckPGDir, "*"))
	if err != nil || len(pgFiles) == 0 {
		t.Fatalf("no PG echo reproducers: %v", err)
	}
	isPG := map[string]bool{}
	for _, f := range pgFiles {
		isPG[f] = true
	}
	files = append(files, pgFiles...)
	principals := []string{"admin", "outsider", "anon", "garbage"}
	for _, f := range files {
		if fi, err := os.Stat(f); err != nil || fi.IsDir() {
			continue // a tool directory, not a corpus entry
		}
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		e, err := repro2http.ParseEntry(filepath.ToSlash(filepath.Join("server/http", f)), data)
		if err != nil {
			t.Fatal(err)
		}
		route, _ := e.Uint(0)
		principal, _ := e.Uint(1)
		shape, _ := e.Uint(2)
		mut, _ := e.Bytes(3)
		in := requestEchoInput{route: uint16(route), principal: uint8(principal), shape: uint8(shape), mut: mut}
		if err := fx.capture.InstallOnce(fx.captureDir, os.Create); err != nil {
			t.Fatal(err)
		}
		r := fx.newRun(t, t.TempDir(), in.seed(), requestEchoRules())
		rt := fx.routes[int(in.route)%len(fx.routes)]
		r.prologue()
		if regress != nil {
			r.router = regress(r.router)
		}
		pr := principals[int(in.principal)%len(principals)]
		var req *sweepReq
		key := fmt.Sprintf("%s %s %s %d", rt.Method, rt.Pattern, pr, in.shape)
		if isPG[f] {
			sh := in.shape % (echoW2ShapeCount + echoPGShapeCount)
			if sh < echoW2ShapeCount {
				req = r.shape(rt, pr, sh, in.mut)
			} else {
				req = r.pgShape(rt, pr, sh-echoW2ShapeCount, in.mut)
			}
			key = fmt.Sprintf("pg %s %s %s %d", rt.Method, rt.Pattern, pr, sh)
		} else {
			req = r.shape(rt, pr, in.shape, in.mut)
		}
		out, f2 := selfcheckOne(t, r, rt, ops, "echo/"+e.SHA256[:12]+" ["+key+"]", e, req, key)
		fails = append(fails, f2...)
		if out != nil {
			replayed++
			writeSelfcheckArtefacts(t, out)
		}
	}
	return replayed, fails
}

// writeSelfcheckArtefacts writes the converted entry when REPRO2HTTP_OUT names a
// directory (never a committed path). WriteArtefacts re-proves the sanitiser first.
func writeSelfcheckArtefacts(t *testing.T, out *repro2http.Sanitised) {
	t.Helper()
	dir := os.Getenv("REPRO2HTTP_OUT")
	if dir == "" {
		return
	}
	if _, err := repro2http.WriteArtefacts(dir, out); err != nil {
		t.Errorf("write artefacts: %v", err)
	}
}

func TestReproToHTTPEchoSelfCheck(t *testing.T) {
	n, fails := runEchoSelfCheck(t, nil)
	for _, f := range fails {
		t.Error(f)
	}
	if n == 0 {
		t.Fatal("no entry was converted")
	}
	t.Logf("echo reproducers converted and replayed: %d", n)
}

// TestReproToHTTPEchoSelfCheckRed is the red proof: a router that answers every
// request with a server error (a stand-in for a regressed check) must make the
// replay fail.
func TestReproToHTTPEchoSelfCheckRed(t *testing.T) {
	broken := func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	}
	_, fails := runEchoSelfCheck(t, broken)
	if len(fails) == 0 {
		t.Fatal("a planted regression did not fail the self-check")
	}
}
