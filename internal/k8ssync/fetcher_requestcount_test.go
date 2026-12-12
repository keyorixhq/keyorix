package k8ssync

// fetcher_requestcount_test.go: the per-call request budget of the fetcher
// (INV-KSYNC-fetcher-resource-bounded). A counting fake Keyorix server holds N
// secrets in one environment and serves BOTH the by-name route and the paged
// list route, so the same test runs against an implementation that resolves a
// secret id by listing (the pre-ADR-133 resolveID) and one that asks for it by
// name; only the second stays within the budget.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// maxFetchRequestsFirstCall is the request budget of one fetch on a fresh fetcher:
// environment resolve, secret by name, secret value. maxFetchRequestsWarmCall is
// the budget once the environment id is cached.
const (
	maxFetchRequestsFirstCall = 3
	maxFetchRequestsWarmCall  = 2
)

// countingKeyorix is a fake server with n secrets, the target among them (id n,
// the last one a list walk would reach). It generates list pages lazily and
// counts requests and response bytes by route.
type countingKeyorix struct {
	srv         *httptest.Server
	requests    atomic.Int64
	bytes       atomic.Int64
	listCalls   atomic.Int64
	byNameCalls atomic.Int64
}

const countingTarget = "target"

// newCountingKeyorix serves n secrets; claimTotalPages > 0 overrides the
// total_pages the list route claims (a hostile claim).
func newCountingKeyorix(t *testing.T, n, claimTotalPages int) *countingKeyorix {
	t.Helper()
	c := &countingKeyorix{}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.requests.Add(1)
		var body string
		switch {
		case strings.HasSuffix(r.URL.Path, "/environments"):
			body = `{"data":{"environments":[{"ID":3,"Name":"production"}]}}`
		case r.URL.Path == "/api/v1/secrets/by-name":
			c.byNameCalls.Add(1)
			if r.URL.Query().Get("name") != countingTarget {
				w.WriteHeader(http.StatusNotFound)
				body = `{"error":"NotFound","message":"Secret not found","code":404}`
				break
			}
			body = fmt.Sprintf(`{"data":{"id":%d,"project_id":7,"environment_id":3,"name":%q,"is_secret":true}}`, n, countingTarget)
		case r.URL.Path == "/api/v1/secrets":
			c.listCalls.Add(1)
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			total := (n + 99) / 100
			if claimTotalPages > 0 {
				total = claimTotalPages
			}
			var items []string
			for id := (page-1)*100 + 1; id <= page*100 && id <= n; id++ {
				name := fmt.Sprintf("secret-%d", id)
				if id == n {
					name = countingTarget
				}
				items = append(items, fmt.Sprintf(`{"ID":%d,"Name":%q,"project_id":7,"environment_id":3}`, id, name))
			}
			body = fmt.Sprintf(`{"data":{"secrets":[%s],"total_pages":%d,"page":%d}}`, strings.Join(items, ","), total, page)
		default:
			id, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/api/v1/secrets/"))
			body = fmt.Sprintf(`{"data":{"value":"s3cr3t","secret":{"id":%d,"project_id":7,"environment_id":3}}}`, id)
		}
		c.bytes.Add(int64(len(body)))
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(c.srv.Close)
	return c
}

// A fetch costs a small constant number of requests whatever the environment holds,
// and whatever total_pages a list would claim. On the list-walking implementation
// the count grows with N (up to the 1000-page cap) and this test is red.
func TestFetcher_RequestsPerCallAreConstant(t *testing.T) {
	for _, tc := range []struct {
		name     string
		n, claim int
	}{
		{"100 secrets", 100, 0},
		{"5000 secrets", 5000, 0},
		{"hostile total_pages in the millions", 150, 3_000_000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCountingKeyorix(t, tc.n, tc.claim)
			f := NewKeyorixFetcher(c.srv.URL, "tok", 7)

			v, err := f.Fetch(context.Background(), "production/"+countingTarget)
			if err != nil || string(v) != "s3cr3t" {
				t.Fatalf("first fetch: %q, %v", v, err)
			}
			if got := c.requests.Load(); got > maxFetchRequestsFirstCall {
				t.Fatalf("first fetch made %d requests (%d list, %d by-name), want at most %d",
					got, c.listCalls.Load(), c.byNameCalls.Load(), maxFetchRequestsFirstCall)
			}

			before := c.requests.Load()
			if _, err := f.Fetch(context.Background(), "production/"+countingTarget); err != nil {
				t.Fatalf("second fetch: %v", err)
			}
			if got := c.requests.Load() - before; got > maxFetchRequestsWarmCall {
				t.Fatalf("warm fetch made %d requests, want at most %d", got, maxFetchRequestsWarmCall)
			}
		})
	}
}

// TestFetcher_EfficiencyTable prints requests and bytes per call for the report
// (go test -run EfficiencyTable -v); it asserts nothing beyond the fetch working.
func TestFetcher_EfficiencyTable(t *testing.T) {
	if !testing.Verbose() {
		t.Skip("report helper: run with -v")
	}
	for _, n := range []int{100, 5000, 100_000} {
		c := newCountingKeyorix(t, n, 0)
		f := NewKeyorixFetcher(c.srv.URL, "tok", 7)
		if _, err := f.Fetch(context.Background(), "production/"+countingTarget); err != nil {
			t.Logf("n=%d: first fetch error: %v", n, err)
			continue
		}
		first := c.requests.Load()
		firstBytes := c.bytes.Load()
		_, _ = f.Fetch(context.Background(), "production/"+countingTarget)
		b, _ := json.Marshal(map[string]int64{"n": int64(n), "first_requests": first, "first_bytes": firstBytes,
			"warm_requests": c.requests.Load() - first, "warm_bytes": c.bytes.Load() - firstBytes})
		t.Logf("EFFICIENCY %s", b)
	}
}
