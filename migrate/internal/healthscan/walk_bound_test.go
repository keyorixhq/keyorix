package healthscan

// walk_bound_test.go: every loop in this package that follows server-supplied structure stops
// at the shared bound and says which one (INV-HEALTHSCAN-walk-bounded). The hostile Vault below
// names far more keys, mounts and folders than the (lowered) limit allows and answers 404 to
// every read, so the old "stop after N SUCCESSFUL reads" caps never trigger.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// hostileLimitVault serves a Vault whose every listing is far longer than the limits used here
// and whose every read is a 404. It counts requests so a test can assert the stop was prompt.
func hostileLimitVault(t *testing.T, limits walkLimits) (*Client, *atomic.Int64) {
	t.Helper()
	const n = 200
	keys := func(prefix string) string {
		var b strings.Builder
		b.WriteString(`{"data":{"keys":[`)
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `"%s%d"`, prefix, i)
		}
		b.WriteString(`]}}`)
		return b.String()
	}
	mounts := func(types []string, opts string) string {
		var b strings.Builder
		b.WriteString(`{"data":{`)
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `"m%d/":{"type":%q%s}`, i, types[i%len(types)], opts)
		}
		b.WriteString(`}}`)
		return b.String()
	}
	var reqs atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs.Add(1)
		p := r.URL.Path
		isList := r.URL.Query().Get("list") == "true"
		switch {
		case p == "/v1/sys/mounts":
			_, _ = w.Write([]byte(mounts([]string{"kv"}, `,"options":{"version":"2"}`)))
		case p == "/v1/sys/auth":
			_, _ = w.Write([]byte(mounts([]string{"approle", "kubernetes", "userpass"}, "")))
		case p == "/v1/sys/policies/acl" && isList:
			_, _ = w.Write([]byte(keys("p")))
		case isList && strings.Contains(p, "/metadata/"): // KV v2 tree: two subfolders, forever.
			_, _ = w.Write([]byte(`{"data":{"keys":["a/","b/"]}}`))
		case isList && strings.HasSuffix(p, "/role"), isList && strings.HasSuffix(p, "/users"):
			_, _ = w.Write([]byte(keys("k")))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return &Client{addr: srv.URL, token: "t", hc: srv.Client(), limits: limits}, &reqs
}

func wantNotCheckedNaming(t *testing.T, res Result, id, bound string) {
	t.Helper()
	if res.Finding != nil || res.Err != nil || res.NotChecked == nil {
		t.Fatalf("want a NotChecked entry, got %+v", res)
	}
	if res.NotChecked.ID != id {
		t.Errorf("NotChecked.ID = %q, want %q", res.NotChecked.ID, id)
	}
	if !strings.Contains(res.NotChecked.Reason, bound) || !strings.Contains(res.NotChecked.Reason, "tree too deep/large") {
		t.Errorf("reason must name %s, got %q", bound, res.NotChecked.Reason)
	}
}

// loopCase is one loop of the audit table: a function that reads once per server-supplied name.
type loopCase struct {
	name string
	run  func(ctx context.Context, c *Client) error
	id   string // check id when the loop is a registered check, "" for an exported reader.
	res  func(ctx context.Context, c *Client) Result
}

func TestEveryServerDrivenLoopStopsAtRequestBound(t *testing.T) {
	cases := []loopCase{
		{name: "checkWildcardSudoPolicies", id: "policy-wildcard-sudo", res: checkWildcardSudoPolicies},
		{name: "checkAppRoleSecretIDHygiene", id: "approle-secret-id-hygiene", res: checkAppRoleSecretIDHygiene},
		{name: "checkLeaseCounts", id: "lease-counts", res: checkLeaseCounts},
		{name: "checkKVv2Config", id: "kv-v2-config", res: checkKVv2Config},
		{name: "checkMigrationReadiness", id: "migration-readiness", res: checkMigrationReadiness},
		{name: "ListPolicies", run: func(ctx context.Context, c *Client) error { _, _, _, err := ListPolicies(ctx, c); return err }},
		{name: "ListAppRoleRoleConfigs", run: func(ctx context.Context, c *Client) error {
			_, _, _, _, err := ListAppRoleRoleConfigs(ctx, c)
			return err
		}},
		{name: "ListKubernetesAuthRoleConfigs", run: func(ctx context.Context, c *Client) error {
			_, _, _, _, err := ListKubernetesAuthRoleConfigs(ctx, c)
			return err
		}},
		{name: "ListUserpassUsers", run: func(ctx context.Context, c *Client) error {
			_, _, _, _, err := ListUserpassUsers(ctx, c)
			return err
		}},
	}
	const limit = 15
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, reqs := hostileLimitVault(t, walkLimits{requests: limit})
			if tc.run != nil {
				// The exported readers feed plan-access, which fails the command on an error.
				err := tc.run(context.Background(), c)
				var wb *WalkBoundError
				if !errors.As(err, &wb) || wb.Bound != "maxWalkRequests" {
					t.Fatalf("want a *WalkBoundError for maxWalkRequests, got %v", err)
				}
			} else {
				wantNotCheckedNaming(t, tc.res(context.Background(), c), tc.id, "maxWalkRequests")
			}
			// sys/* discovery reads are not counted; the loop itself stops at the bound.
			if got := reqs.Load(); got > limit+5 {
				t.Errorf("server saw %d requests, want at most %d", got, limit+5)
			}
		})
	}
}

func TestCheckSecretStaleness_WideTreeFailsClosedAtListBound(t *testing.T) {
	c, reqs := hostileLimitVault(t, walkLimits{lists: 40})
	wantNotCheckedNaming(t, checkSecretStaleness(context.Background(), c), "secret-staleness", "maxWalkLists")
	if got := reqs.Load(); got > 40+5 {
		t.Errorf("server saw %d requests, want at most %d", got, 40+5)
	}
}

// TestCheckSecretStaleness_UnreadableLeavesFailClosedAtRequestBound: leaves that answer 404 never
// reduce maxKVLeavesInspected, so only the request bound can stop a LIST naming endless leaves.
func TestCheckSecretStaleness_UnreadableLeavesFailClosedAtRequestBound(t *testing.T) {
	var reqs atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs.Add(1)
		switch {
		case r.URL.Path == "/v1/sys/mounts":
			_, _ = w.Write([]byte(`{"data":{"wide/":{"type":"kv","options":{"version":"2"}}}}`))
		case r.URL.Query().Get("list") == "true":
			_, _ = w.Write([]byte(`{"data":{"keys":["l0","l1","l2","l3","l4","l5","l6","l7","l8","l9","l10","l11","l12","l13","l14","l15","l16","l17","l18","l19"]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	c := &Client{addr: srv.URL, token: "t", hc: srv.Client(), limits: walkLimits{requests: 8}}
	wantNotCheckedNaming(t, checkSecretStaleness(context.Background(), c), "secret-staleness", "maxWalkRequests")
	if got := reqs.Load(); got > 8+2 {
		t.Errorf("server saw %d requests, want at most %d", got, 8+2)
	}
}

// TestRun_BoundHitIsReportedNotAborted: through RunChecks a bound hit in one check is one
// NotChecked entry naming the bound; the other check still reports.
func TestRun_BoundHitIsReportedNotAborted(t *testing.T) {
	c, _ := hostileLimitVault(t, walkLimits{lists: 10})
	r := RunChecks(context.Background(), c, "http://hostile", "test", []Check{
		{ID: "secrets-engines-inventory", Title: "Secrets engines inventory", Fn: checkSecretsEnginesInventory},
		{ID: "secret-staleness", Title: "Stale secrets (>365 days)", Fn: checkSecretStaleness},
	})
	if len(r.Findings) != 1 || len(r.NotChecked) != 1 || !strings.Contains(r.NotChecked[0].Reason, "maxWalkLists") {
		t.Errorf("findings=%+v notChecked=%+v", r.Findings, r.NotChecked)
	}
}

// TestWalkBound_Counters pins the three bounds on the counter itself, with the real constants.
func TestWalkBound_Counters(t *testing.T) {
	check := func(name string, err error, bound string) {
		t.Helper()
		var wb *WalkBoundError
		if !errors.As(err, &wb) || wb.Bound != bound {
			t.Errorf("%s: want a %s bound error, got %v", name, bound, err)
		}
	}
	b := &walkBound{limits: walkLimits{}.withDefaults()}
	if err := b.list(maxWalkDepth); err != nil {
		t.Errorf("depth %d is the last allowed level, got %v", maxWalkDepth, err)
	}
	check("depth", b.list(maxWalkDepth+1), "maxWalkDepth")

	b = &walkBound{limits: walkLimits{}.withDefaults()}
	for i := range maxWalkLists {
		if err := b.list(0); err != nil {
			t.Fatalf("list %d of %d refused: %v", i+1, maxWalkLists, err)
		}
	}
	check("lists", b.list(0), "maxWalkLists")

	b = &walkBound{limits: walkLimits{}.withDefaults()}
	for i := range maxWalkRequests {
		if err := b.request(); err != nil {
			t.Fatalf("request %d of %d refused: %v", i+1, maxWalkRequests, err)
		}
	}
	check("requests", b.request(), "maxWalkRequests")
}

// TestListKVKeys_IsOneRequestAndNeverRecurses pins ListKVKeys: one LIST per call, folder keys
// returned as names and never followed. plan-access bounds its own use of it by the number of
// projects it knows locally, not by what the server names.
func TestListKVKeys_IsOneRequestAndNeverRecurses(t *testing.T) {
	var reqs atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs.Add(1)
		_, _ = w.Write([]byte(`{"data":{"keys":["s/","t/"]}}`))
	}))
	t.Cleanup(srv.Close)
	c := &Client{addr: srv.URL, token: "t", hc: srv.Client()}
	keys, status, err := ListKVKeys(context.Background(), c, KVMount{Path: "secret/", KVVersion: 2}, "")
	if err != nil || status != StatusOK || len(keys) != 2 {
		t.Fatalf("keys=%v status=%d err=%v", keys, status, err)
	}
	if got := reqs.Load(); got != 1 {
		t.Errorf("ListKVKeys issued %d requests, want exactly 1 (it must not follow folder keys)", got)
	}
}

// TestExistingCapsStayPinned pins the two caps that were already in place and are not part of
// walkBound: the top-level secret count per mount and the KV leaf budget.
func TestExistingCapsStayPinned(t *testing.T) {
	t.Run("maxSecretsCountedPerMount", func(t *testing.T) {
		var b strings.Builder
		b.WriteString(`{"data":{"keys":[`)
		for i := range maxSecretsCountedPerMount + 500 {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `"s%d"`, i)
		}
		b.WriteString(`]}}`)
		c, _ := fakeServer(t, map[string]string{"/v1/secret/": b.String()})
		n, truncated, err := countTopLevelSecrets(context.Background(), c, "secret/", "1")
		if err != nil || !truncated || n != maxSecretsCountedPerMount {
			t.Errorf("count=%d truncated=%v err=%v, want %d truncated", n, truncated, err, maxSecretsCountedPerMount)
		}
	})
	t.Run("maxKVLeavesInspected", func(t *testing.T) {
		var keys strings.Builder
		for i := range maxKVLeavesInspected + 100 {
			if i > 0 {
				keys.WriteByte(',')
			}
			fmt.Fprintf(&keys, `"k%d"`, i)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/v1/sys/mounts":
				_, _ = w.Write([]byte(`{"data":{"secret/":{"type":"kv","options":{"version":"2"}}}}`))
			case r.URL.Query().Get("list") == "true":
				_, _ = w.Write([]byte(`{"data":{"keys":[` + keys.String() + `]}}`))
			default:
				_, _ = w.Write([]byte(`{"data":{"updated_time":"2099-01-01T00:00:00Z"}}`))
			}
		}))
		t.Cleanup(srv.Close)
		c := &Client{addr: srv.URL, token: "t", hc: srv.Client()}
		res := checkSecretStaleness(context.Background(), c)
		want := fmt.Sprintf("%d secrets inspected", maxKVLeavesInspected)
		if res.Finding == nil || !strings.Contains(res.Finding.Evidence, want) || !strings.Contains(res.Finding.Evidence, "truncated at") {
			t.Errorf("want a truncated finding with %q, got %+v", want, res)
		}
	})
}
