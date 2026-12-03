package azuresource

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/migrate/internal/hostile"
)

// TestAzHostileRoutes_SeedIndicesStable fails when a FuzzAzureSourceHostileEndpoint seed or
// committed corpus entry targets a route that correct code never requests. hostile mutates
// routes[Route%len(routes)], so inserting a route before an existing one shifts every seed
// behind it; a seed aimed at an unrequested route runs pristine and the fuzz target stays
// green while its regression coverage is gone. It does NOT check that the mutation a seed
// applies still reaches the oracle it was written for, only that its route is requested.
func TestAzHostileRoutes_SeedIndicesStable(t *testing.T) {
	routes := azHostileRoutes()
	requested := azPristineRequestedRoutes(t)

	check := func(label string, p hostile.Program) {
		if p.Pristine() {
			return
		}
		name := routes[p.Route%len(routes)].Name
		if !requested[name] {
			t.Errorf("%s (%s) targets route %q, which a pristine List never requests: the seed is inert", label, p, name)
		}
	}
	for i, p := range azHostileSeeds {
		check("seed "+strconv.Itoa(i), p)
	}

	dir := filepath.Join("testdata", "fuzz", "FuzzAzureSourceHostileEndpoint")
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read corpus dir: %v", err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			t.Fatalf("read corpus %s: %v", f.Name(), err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) != 2 || !strings.HasPrefix(lines[1], "[]byte(") || !strings.HasSuffix(lines[1], ")") {
			t.Fatalf("corpus %s: unexpected format %q", f.Name(), raw)
		}
		b, err := strconv.Unquote(strings.TrimSuffix(strings.TrimPrefix(lines[1], "[]byte("), ")"))
		if err != nil {
			t.Fatalf("corpus %s: unquote: %v", f.Name(), err)
		}
		check("corpus "+f.Name(), hostile.Decode([]byte(b)))
	}
}

// azPristineRequestedRoutes runs List once against unmutated routes and returns the names of
// the routes it requested.
func azPristineRequestedRoutes(t *testing.T) map[string]bool {
	t.Helper()
	h := hostile.New(hostile.Config{Routes: azHostileRoutes(), TLS: true})
	defer h.Close()
	cl, err := azHostileClient(h)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	c := New(Config{VaultURL: h.URL()})
	c.newClient = func(context.Context) (azAPI, error) { return cl, nil }
	if _, _, err := c.List(t.Context()); err != nil {
		t.Fatalf("pristine List: %v", err)
	}
	requested := map[string]bool{}
	for _, r := range azHostileRoutes() {
		requested[r.Name] = len(h.Served(r.Name)) > 0
	}
	if !requested["list"] || !requested["get"] || requested["off"] {
		t.Fatalf("pristine List requested %v, want list and get but not off", requested)
	}
	return requested
}
