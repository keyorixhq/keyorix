package handlers

// repro2http_selfcheck_test.go -- the committed federated-login reproducer,
// converted to a sanitised request and replayed against the router the harness
// builds (the production handlers on their production paths).
//
// The decoding is the harness's own: fedEnv.runFlow builds the requests of the flow
// from the entry's arguments. A recording wrapper on the router captures the FIRST
// request the flow sends and the status it got; that is the request converted. The
// later steps of a flow need state from earlier responses and are not converted.
// The converted request is replayed on a fresh router of the same fixture and the
// status class must match the pinned expectation. The planted-regression test shows
// the check can fail.

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/scripts/fuzzing/repro2http"
)

const selfcheckFedDir = "testdata/fuzz/FuzzFederatedLoginHandlers"

// fedExpect is the status class of the fixed behaviour of the first request, by the
// first 12 hex digits of the reproducer's sha256.
var fedExpect = map[string]int{"7934b0b9bd92": 3}

type fedFirst struct {
	method, target string
	header         http.Header
	body           []byte
	status         int
}

type statusSpy struct {
	http.ResponseWriter
	code int
}

func (s *statusSpy) WriteHeader(c int) {
	if s.code == 0 {
		s.code = c
	}
	s.ResponseWriter.WriteHeader(c)
}

func (s *statusSpy) Write(b []byte) (int, error) {
	if s.code == 0 {
		s.code = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func recordFirst(e *fedEnv, first *fedFirst) {
	wrap := func(inner http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			spy := &statusSpy{ResponseWriter: w}
			rec := first.method == ""
			if rec {
				b, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(b))
				first.method, first.target, first.header, first.body = r.Method, r.URL.RequestURI(), r.Header.Clone(), b
			}
			inner.ServeHTTP(spy, r)
			if rec {
				first.status = spy.code
			}
		})
	}
	e.router, e.tlsRtr = wrap(e.router), wrap(e.tlsRtr)
}

func runFedSelfCheck(t *testing.T, regress func(http.Handler) http.Handler) (replayed int, fails []string, got map[string]int) {
	t.Helper()
	got = map[string]int{}
	files, err := filepath.Glob(filepath.Join(selfcheckFedDir, "*"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no federated reproducers: %v", err)
	}
	doc, err := os.ReadFile(filepath.Join("openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	ops, err := repro2http.OpenAPIOps(doc)
	if err != nil {
		t.Fatal(err)
	}
	// The login start of a browser redirect flow is a route that is deliberately
	// not in openapi.yaml (server/http/openapi_exempt.d). It is accepted only when
	// the exemption names it.
	exempt, err := filepath.Glob(filepath.Join("..", "openapi_exempt.d", "*.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range exempt {
		b, err := os.ReadFile(x)
		if err != nil {
			t.Fatal(err)
		}
		op, _, _ := strings.Cut(string(b), "\t")
		m, p, _ := strings.Cut(op, " ")
		ops[m+" "+repro2http.NormalizePath(p)] = true
	}
	for _, f := range files {
		if fi, err := os.Stat(f); err != nil || fi.IsDir() {
			continue // a tool directory, not a corpus entry
		}
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		ent, err := repro2http.ParseEntry(filepath.ToSlash(filepath.Join("server/http/handlers", f)), data)
		if err != nil {
			t.Fatal(err)
		}
		var u [4]uint64
		for i := range u {
			u[i], _ = ent.Uint(i)
		}
		p1, _ := ent.Bytes(4)
		p2, _ := ent.Bytes(5)
		p3, _ := ent.Bytes(6)
		raw, _ := ent.Bytes(7)
		fl := fedFlow{uint8(u[0]), uint8(u[1]), uint8(u[2]), uint8(u[3]), string(p1), string(p2), string(p3), raw}
		key := ent.SHA256[:12]

		// the original run, recorded
		env := newFedEnv(t)
		var first fedFirst
		recordFirst(env, &first)
		env.runFlow(t, fl, fedMutation{})
		if first.method == "" {
			fails = append(fails, "fed/"+key+": the flow sent no request")
			continue
		}
		want, pinned := fedExpect[key]
		if !pinned {
			fails = append(fails, "fed/"+key+": no pinned expectation")
			want = 3
		}
		path, _, _ := strings.Cut(first.target, "?")
		if !repro2http.InSpec(ops, first.method, path) {
			fails = append(fails, fmt.Sprintf("fed/%s: %s %s is neither an operation of openapi.yaml nor an exempted route", key, first.method, path))
		}
		out, err := (&repro2http.Sanitiser{Secrets: map[string]repro2http.Class{fedCanary: repro2http.ClassCanary}}).Sanitise(repro2http.Request{
			Source: repro2http.Source{Target: "federated-login", Path: ent.Path, SHA256: ent.SHA256},
			Method: first.method, Target: first.target, Header: first.header, Body: first.body, ExpectClass: want,
		})
		if err != nil {
			fails = append(fails, "fed/"+key+": "+err.Error())
			continue
		}
		m, target, h, body, err := out.Materialise(map[repro2http.Class]string{repro2http.ClassCanary: fedCanary})
		if err != nil {
			fails = append(fails, "fed/"+key+": "+err.Error())
			continue
		}
		// the replay, on a fresh fixture
		env2 := newFedEnv(t)
		rt := env2.router
		if fl.flags&0x80 != 0 {
			rt = env2.tlsRtr
		}
		if regress != nil {
			rt = regress(rt)
		}
		r := httptest.NewRequest(m, target, bytes.NewReader(body))
		r.Header = h
		r.RemoteAddr = env2.ip()
		w := httptest.NewRecorder()
		rt.ServeHTTP(w, r)
		replayed++
		got[key] = w.Code / 100
		if w.Code/100 != want {
			fails = append(fails, fmt.Sprintf("fed/%s: status class %d, want %d", key, w.Code/100, want))
		}
		if dir := os.Getenv("REPRO2HTTP_OUT"); dir != "" {
			if _, err := repro2http.WriteArtefacts(dir, out); err != nil {
				t.Errorf("write artefacts: %v", err)
			}
		}
	}
	return
}

func TestReproToHTTPFederatedSelfCheck(t *testing.T) {
	n, fails, got := runFedSelfCheck(t, nil)
	if n == 0 {
		t.Fatal("no entry was converted")
	}
	for _, f := range fails {
		t.Error(f)
	}
	t.Logf("federated reproducers replayed: %d, observed classes %v", n, got)
}

func TestReproToHTTPFederatedSelfCheckRed(t *testing.T) {
	broken := func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	}
	_, fails, _ := runFedSelfCheck(t, broken)
	if len(fails) == 0 {
		t.Fatal("a planted regression did not fail the self-check")
	}
}
