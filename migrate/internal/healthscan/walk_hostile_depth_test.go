package healthscan

// walk_hostile_depth_test.go: the secret-staleness KV walk against a hostile Vault whose tree
// never ends (INV-HEALTHSCAN-walk-bounded). Uses only identifiers that exist before the fix so
// the red proof at the base commit is a runtime failure, not a compile error.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// hostileDepthLimit mirrors vaultsource's maxWalkDepth (64) as a literal on purpose: the test
// must not move when the production constant does (TestWalkBoundsMirrorVaultsource ties the
// constant to vaultsource).
const hostileDepthLimit = 64

// newEndlessTreeVault serves one KV v2 mount "secret/" whose every metadata/ LIST answers
// {"keys":["s/"]}: a self-referential tree with one subfolder per level that never ends. A
// server-side kill switch (answering 500 after killAfter requests) keeps a scanner WITHOUT the
// bound from running away, so the unfixed code fails an assertion instead of hanging the run.
func newEndlessTreeVault(t *testing.T, killAfter int64) (*Client, *atomic.Int64) {
	t.Helper()
	var reqs atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reqs.Add(1) > killAfter {
			http.Error(w, "kill switch", http.StatusInternalServerError)
			return
		}
		if r.URL.Path == "/v1/sys/mounts" {
			_, _ = w.Write([]byte(`{"data":{"secret/":{"type":"kv","options":{"version":"2"}}}}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"keys":["s/"]}}`))
	}))
	t.Cleanup(srv.Close)
	return &Client{addr: srv.URL, token: "t", hc: srv.Client()}, &reqs
}

func TestCheckSecretStaleness_EndlessFolderTreeFailsClosedAtDepth(t *testing.T) {
	c, reqs := newEndlessTreeVault(t, 5000)
	res := checkSecretStaleness(context.Background(), c)

	if res.Finding != nil {
		t.Fatalf("a tree that never ends must not produce a finding (silent truncation / false 'no findings'): %+v", res.Finding)
	}
	if res.Err != nil {
		t.Fatalf("hitting a bound must be a NotChecked entry, not an error that aborts the scan: %v", res.Err)
	}
	if res.NotChecked == nil {
		t.Fatalf("expected a NotChecked entry, got %+v (server saw %d requests)", res, reqs.Load())
	}
	if res.NotChecked.ID != "secret-staleness" {
		t.Errorf("NotChecked.ID = %q, want secret-staleness", res.NotChecked.ID)
	}
	if !strings.Contains(res.NotChecked.Reason, "maxWalkDepth") || !strings.Contains(res.NotChecked.Reason, "tree too deep/large") {
		t.Errorf("reason must name the bound that was hit, got %q", res.NotChecked.Reason)
	}
	// sys/mounts + one LIST per level up to the depth bound, plus the one that trips it.
	if got, max := reqs.Load(), int64(hostileDepthLimit+3); got > max {
		t.Errorf("server saw %d requests, want at most %d: the walk followed the hostile tree past the depth bound", got, max)
	}
}

// TestRun_EndlessFolderTreeDoesNotAbortScan: the same hostile Vault through RunChecks: the other
// checks' results survive and the staleness check lands in Report.NotChecked.
func TestRun_EndlessFolderTreeDoesNotAbortScan(t *testing.T) {
	c, _ := newEndlessTreeVault(t, 5000)
	checks := []Check{
		{ID: "secrets-engines-inventory", Title: "Secrets engines inventory", Fn: checkSecretsEnginesInventory},
		{ID: "secret-staleness", Title: "Stale secrets (>365 days)", Fn: checkSecretStaleness},
	}
	r := RunChecks(context.Background(), c, "http://hostile", "test", checks)
	if len(r.Findings) != 1 || r.Findings[0].ID != "secrets-engines-inventory" {
		t.Errorf("the inventory check must still report, findings = %+v", r.Findings)
	}
	if len(r.NotChecked) != 1 || r.NotChecked[0].ID != "secret-staleness" || !strings.Contains(r.NotChecked[0].Reason, "maxWalkDepth") {
		t.Errorf("secret-staleness must be NotChecked naming the bound, got %+v", r.NotChecked)
	}
}
