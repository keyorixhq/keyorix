package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/scripts/fuzzing/reachgen"
)

// TestWriteJSONRoundTrip builds a small synthetic reachgen.Result (not a real
// scan -- the library's own tests in ../.. cover Scan itself) and checks that
// writeJSON's output carries every field a downstream reconciler (the shared
// target model) needs: which package/func, whether it's fuzzable and
// uncovered, each call site's enclosing function and provenance, and the
// untrusted-sites count reachgen.Entry.UntrustedSites() computes.
func TestWriteJSONRoundTrip(t *testing.T) {
	res := &reachgen.Result{
		Entries: []reachgen.Entry{
			{
				Module: "github.com/example/lib",
				Pkg:    "github.com/example/lib/parse",
				Func:   "Parse",
				Sig:    "([]byte) (*Doc, error)",
				Params: []string{"bytes"},
				Sites: []reachgen.CallSite{
					{Pkg: "github.com/keyorixhq/keyorix/server/http", File: "handler.go", Line: 42,
						Func: "handleUpload", Prov: []reachgen.Provenance{reachgen.ProvRequest}},
					{Pkg: "github.com/keyorixhq/keyorix/internal/migrate", File: "migrate.go", Line: 7,
						Func: "loadSeed", Prov: []reachgen.Provenance{reachgen.ProvStatic}},
				},
				Covered:  false,
				ProvAgg:  map[reachgen.Provenance]int{reachgen.ProvRequest: 1, reachgen.ProvStatic: 1},
				Fuzzable: true,
				IsMethod: false,
			},
		},
		LoadErrors: []string{"offline: could not load github.com/foo/bar"},
	}

	path := filepath.Join(t.TempDir(), "out.json")
	if err := writeJSON(path, res); err != nil {
		t.Fatalf("writeJSON: %v", err)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- test reads its own t.TempDir() file
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	var got jsonResult
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if len(got.Entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(got.Entries))
	}
	e := got.Entries[0]

	if e.Pkg != "github.com/example/lib/parse" || e.Func != "Parse" {
		t.Errorf("pkg/func = %q/%q, want github.com/example/lib/parse/Parse", e.Pkg, e.Func)
	}
	if !e.Fuzzable || e.Covered {
		t.Errorf("fuzzable/covered = %v/%v, want true/false", e.Fuzzable, e.Covered)
	}
	// This is the field a reconciler keys its reachability join on: it must be
	// the real call site, not the third-party Pkg/Func being called.
	if len(e.Sites) != 2 || e.Sites[0].Func != "handleUpload" || e.Sites[0].Pkg != "github.com/keyorixhq/keyorix/server/http" {
		t.Fatalf("sites = %+v, want site[0].func=handleUpload in server/http", e.Sites)
	}
	if !e.Sites[0].Untrusted {
		t.Errorf("sites[0].Untrusted = false, want true (ProvRequest)")
	}
	if e.Sites[1].Untrusted {
		t.Errorf("sites[1].Untrusted = true, want false (ProvStatic only)")
	}
	// UntrustedSites must equal the library's own count (one of two sites),
	// not some re-derivation in the cmd package.
	if e.UntrustedSites != 1 {
		t.Errorf("untrusted_sites = %d, want 1", e.UntrustedSites)
	}
	if e.ProvenanceCount["request-body"] != 1 || e.ProvenanceCount["static"] != 1 {
		t.Errorf("provenance_count = %v, want request-body:1 static:1", e.ProvenanceCount)
	}

	if len(got.LoadErrors) != 1 || got.LoadErrors[0] != res.LoadErrors[0] {
		t.Errorf("load_errors = %v, want %v", got.LoadErrors, res.LoadErrors)
	}
}

// TestWriteJSONOmitsEmptyLoadErrors checks the `omitempty` on load_errors: a
// clean scan's JSON should not carry a null/empty array a downstream tool
// would have to special-case.
func TestWriteJSONOmitsEmptyLoadErrors(t *testing.T) {
	res := &reachgen.Result{Entries: []reachgen.Entry{{Module: "m", Pkg: "p", Func: "F"}}}
	path := filepath.Join(t.TempDir(), "out.json")
	if err := writeJSON(path, res); err != nil {
		t.Fatalf("writeJSON: %v", err)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- test reads its own t.TempDir() file
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := raw["load_errors"]; ok {
		t.Errorf("load_errors present in JSON with no load errors, want omitted")
	}
}
