package handlers

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// TestSCIMStateChangeMatchesCoverageDoc binds the scim-state-change family of
// docs/fuzzing/handler-oracle-coverage.md to the harness that implements it: the non-GET
// routes of the scim_state_change_fuzz_test.go router must equal the backticked keys of the
// doc's "## scim-state-change" section, in both directions. Together with the authzdiff
// TestHandlerOracleCoverageIsCurrent (doc section == scimStateChange map) the chain is
// harness routes -> doc section -> authzdiff map.
//
// It checks the route table the harness copies from server/http/router.go, not the
// production router itself.
func TestSCIMStateChangeMatchesCoverageDoc(t *testing.T) {
	w := newSCIMWorld(t)
	r, ok := w.router.(chi.Routes)
	if !ok {
		t.Fatalf("harness router is %T, want chi.Routes", w.router)
	}
	inHarness := map[string]bool{}
	err := chi.Walk(r, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if method != http.MethodGet {
			inHarness["REST "+method+" "+route] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(inHarness) == 0 {
		t.Fatal("harness router has no non-GET route: the walk found nothing")
	}

	b, err := os.ReadFile(filepath.Join(srcpath.RepoRoot(), "docs", "fuzzing", "handler-oracle-coverage.md"))
	if err != nil {
		t.Fatal(err)
	}
	inDoc := map[string]bool{}
	in := false
	for l := range strings.SplitSeq(string(b), "\n") {
		switch {
		case strings.HasPrefix(l, "## scim-state-change"):
			in = true
		case strings.HasPrefix(l, "## "):
			in = false
		case in && strings.HasPrefix(l, "- `"):
			_, rest, _ := strings.Cut(l, "`")
			key, _, _ := strings.Cut(rest, "`")
			inDoc[key] = true
		}
	}
	if len(inDoc) == 0 {
		t.Fatal("docs/fuzzing/handler-oracle-coverage.md has no keys under '## scim-state-change'")
	}

	for route := range inHarness {
		if !inDoc[route] {
			t.Errorf("%s is routed by the harness but missing from the doc's scim-state-change section", route)
		}
	}
	for route := range inDoc {
		if !inHarness[route] {
			t.Errorf("%s: doc key has no route in the harness", route)
		}
	}
}
