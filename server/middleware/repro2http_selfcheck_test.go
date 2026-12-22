package middleware

// repro2http_selfcheck_test.go -- the committed chi route-differential reproducer,
// converted to a sanitised request and replayed against the route-table replica
// that the differential test itself serves (the real PAT-restriction middleware
// over the real route table).
//
// The decoding (method index into methodSet, raw path) is the harness's own, and so
// is makeReq, which builds the request. The converted request carries the bearer of
// a restricted token as the marker {{token_pat}}; the replica takes the restriction
// from the context, so the bound value is a stand-in. The expected status class is
// pinned by the logical request. The planted-regression test shows it can fail.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/scripts/fuzzing/repro2http"
)

const selfcheckChiDir = "testdata/fuzz/FuzzChiAuthzRouteDifferential"

// chiExpect is the status class of the fixed behaviour (a restricted token is
// refused), by the first 12 hex digits of the reproducer's sha256. The entry names
// no route index, so a route added elsewhere does not move the pin.
var chiExpect = map[string]int{"49eedbcabfcc": 4}

const selfcheckStandIn = "PLANTED-restricted-token-0001"

func runChiSelfCheck(t *testing.T, regress func(http.Handler) http.Handler) (replayed int, fails []string, got map[string]int) {
	t.Helper()
	got = map[string]int{}
	h := buildReplica(t, loadInventory(t), realPATFactory)
	if regress != nil {
		h = regress(h)
	}
	files, err := filepath.Glob(filepath.Join(selfcheckChiDir, "*"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no chi reproducers: %v", err)
	}
	for _, f := range files {
		if fi, err := os.Stat(f); err != nil || fi.IsDir() {
			continue // a tool directory, not a corpus entry
		}
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		e, err := repro2http.ParseEntry(filepath.ToSlash(filepath.Join("server/middleware", f)), data)
		if err != nil {
			t.Fatal(err)
		}
		mIdx, _ := e.Uint(0)
		pb, _ := e.Bytes(1)
		method, path := methodSet[int(mIdx)%len(methodSet)], string(pb)
		// This entry is a routing edge case (the path is not an operation of
		// openapi.yaml, neither raw nor decoded and cleaned); it is converted because
		// a real server, and any proxy in front of it, must treat it the same way.
		hdr := http.Header{"Authorization": {"Bearer " + selfcheckStandIn}}
		key := e.SHA256[:12]
		want, pinned := chiExpect[key]
		if !pinned {
			fails = append(fails, "chi/"+key+": no pinned expectation")
			want = 4
		}
		out, err := (&repro2http.Sanitiser{Secrets: map[string]repro2http.Class{selfcheckStandIn: repro2http.ClassToken}}).Sanitise(repro2http.Request{
			Source: repro2http.Source{Target: "chi", Path: e.Path, SHA256: e.SHA256},
			Method: method, Target: path, Header: hdr, ExpectClass: want,
		})
		if err != nil {
			fails = append(fails, "chi/"+key+": "+err.Error())
			continue
		}
		m, target, _, _, err := out.Materialise(map[repro2http.Class]string{repro2http.ClassToken: selfcheckStandIn})
		if err != nil {
			fails = append(fails, "chi/"+key+": "+err.Error())
			continue
		}
		req, ok := makeReq(m, target, true)
		if !ok {
			fails = append(fails, "chi/"+key+": materialised target is not a request URI")
			continue
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		replayed++
		got[key] = rec.Code / 100
		if rec.Code/100 != want {
			fails = append(fails, fmt.Sprintf("chi/%s: status class %d, want %d", key, rec.Code/100, want))
		}
		if dir := os.Getenv("REPRO2HTTP_OUT"); dir != "" {
			if _, err := repro2http.WriteArtefacts(dir, out); err != nil {
				t.Errorf("write artefacts: %v", err)
			}
		}
	}
	return
}

func TestReproToHTTPChiSelfCheck(t *testing.T) {
	n, fails, got := runChiSelfCheck(t, nil)
	if n == 0 {
		t.Fatal("no entry was converted")
	}
	for _, f := range fails {
		t.Error(f)
	}
	t.Logf("chi reproducers replayed: %d, observed classes %v", n, got)
}

func TestReproToHTTPChiSelfCheckRed(t *testing.T) {
	open := func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	}
	_, fails, _ := runChiSelfCheck(t, open)
	if len(fails) == 0 {
		t.Fatal("a planted regression did not fail the self-check")
	}
}
