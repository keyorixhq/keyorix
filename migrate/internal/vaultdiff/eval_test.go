package vaultdiff

import (
	"encoding/json"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/keyorixhq/keyorix/migrate/internal/healthscan"
)

func pol(stanzas ...Stanza) []Policy        { return []Policy{{Name: "p0", Stanzas: stanzas}} }
func st(path string, caps ...string) Stanza { return Stanza{Path: path, Caps: caps} }

func caps1(t *testing.T, ps []Policy, path string) []string {
	t.Helper()
	m, err := Local{}.Capabilities(ps, []string{path})
	if err != nil {
		t.Fatal(err)
	}
	return m[path]
}

func TestLocal_Semantics(t *testing.T) {
	cases := []struct {
		name string
		ps   []Policy
		path string
		want []string
	}{
		{"no match is deny", pol(st("a/b", "read")), "a/c", []string{"deny"}},
		{"exact", pol(st("a/b", "read", "list")), "a/b", []string{"list", "read"}},
		{"exact does not match below", pol(st("a/b", "read")), "a/b/c", []string{"deny"}},
		{"glob matches itself and below", pol(st("a/b*", "read")), "a/b", []string{"read"}},
		{"glob below", pol(st("a/b/*", "read")), "a/b/c/d", []string{"read"}},
		{"glob does not match the bare directory", pol(st("a/b/*", "read")), "a/b", []string{"deny"}},
		{"partial glob", pol(st("a/d*", "read")), "a/db2", []string{"read"}},
		{"exact beats glob", pol(st("a/*", "read"), st("a/b", "update")), "a/b", []string{"update"}},
		{"longer glob beats shorter", pol(st("a/*", "read"), st("a/b/*", "update")), "a/b/c", []string{"update"}},
		{"specific allow shadows broader deny", pol(st("a/*", "deny"), st("a/b/*", "read")), "a/b/c", []string{"read"}},
		{"specific deny shadows broader allow", pol(st("a/*", "read"), st("a/b/*", "deny")), "a/b/c", []string{"deny"}},
		{"deny wins on the same path across policies", []Policy{{Name: "x", Stanzas: []Stanza{st("a/b", "read")}}, {Name: "y", Stanzas: []Stanza{st("a/b", "deny")}}}, "a/b", []string{"deny"}},
		{"same path unions", []Policy{{Name: "x", Stanzas: []Stanza{st("a/b", "read")}}, {Name: "y", Stanzas: []Stanza{st("a/b", "update")}}}, "a/b", []string{"read", "update"}},
		{"deny ignores sibling capabilities", pol(st("a/b", "deny", "read", "sudo")), "a/b", []string{"deny"}},
		{"plus is one segment", pol(st("a/+/c", "read")), "a/b/c", []string{"read"}},
		{"plus is not two segments", pol(st("a/+/c", "read")), "a/b/x/c", []string{"deny"}},
		{"plus glob", pol(st("a/+/*", "read")), "a/b/c/d", []string{"read"}},
		{"plus loses to deeper literal glob", pol(st("a/+/*", "read"), st("a/b/*", "deny")), "a/b/c", []string{"deny"}},
		{"fewer plus wins at equal first wildcard", pol(st("a/+/c", "read"), st("a/b/c", "update")), "a/b/c", []string{"update"}},
		{"templated never matches", pol(st("a/{{identity.entity.name}}/*", "read")), "a/x/y", []string{"deny"}},
	}
	for _, c := range cases {
		if got := caps1(t, c.ps, c.path); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v on %s = %v, want %v", c.name, c.ps[0].Stanzas, c.path, got, c.want)
		}
	}
}

// Overlap must be reachable: some generated probe is matched by two stanzas, otherwise the
// precedence rules of the evaluators would never be exercised.
func TestGenerator_OverlappingStanzasAreReachable(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	for i := 0; i < 500; i++ {
		b := make([]byte, RecSize*MaxRecs)
		rng.Read(b)
		ps := GenPolicies(b)
		for _, q := range Queries(ps) {
			n := 0
			for _, p := range ps {
				for _, s := range p.Stanzas {
					if matchPattern(s.Path, q) {
						n++
					}
				}
			}
			if n > 1 {
				return
			}
		}
	}
	t.Fatal("no probe was ever matched by two stanzas")
}

// fakeVault speaks the request/response shapes of Vault's HTTP API (policies, token create/revoke,
// sys/capabilities), answering with Local. It checks what the Real client sends.
type fakeVault struct {
	mu        sync.Mutex
	policies  map[string]string
	tokens    map[string][]string
	revoked   int
	badHeader int
	puts      int
	nested    bool // answer under "data" only, not repeated at top level
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("X-Vault-Token") != "root-test" {
		f.badHeader++
		http.Error(w, `{"errors":["permission denied"]}`, 403)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	p := strings.TrimPrefix(r.URL.Path, "/v1/")
	switch {
	case strings.HasPrefix(p, "sys/policies/acl/") && r.Method == "PUT":
		f.puts++
		f.policies[strings.TrimPrefix(p, "sys/policies/acl/")] = body["policy"].(string)
	case strings.HasPrefix(p, "sys/policies/acl/") && r.Method == "DELETE":
		delete(f.policies, strings.TrimPrefix(p, "sys/policies/acl/"))
	case p == "auth/token/create":
		if body["no_default_policy"] != true {
			http.Error(w, `{"errors":["default policy would widen the oracle"]}`, 400)
			return
		}
		var names []string
		for _, n := range body["policies"].([]any) {
			names = append(names, n.(string))
		}
		f.tokens["tok-1"] = names
		_, _ = w.Write([]byte(`{"auth":{"client_token":"tok-1"}}`))
	case p == "auth/token/revoke":
		delete(f.tokens, body["token"].(string))
		f.revoked++
	case p == "sys/capabilities":
		var ps []Policy
		for _, n := range f.tokens[body["token"].(string)] {
			bl := parseForFake(f.policies[n])
			ps = append(ps, Policy{Name: n, Stanzas: bl})
		}
		var paths []string
		for _, q := range body["paths"].([]any) {
			paths = append(paths, q.(string))
		}
		m, _ := Local{}.Capabilities(ps, paths)
		out := map[string]any{"data": m}
		if !f.nested {
			for k, v := range m {
				out[k] = v
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	default:
		http.NotFound(w, r)
	}
}

func TestReal_AgainstFakeServer(t *testing.T) {
	for _, nested := range []bool{false, true} {
		f := &fakeVault{policies: map[string]string{}, tokens: map[string][]string{}, nested: nested}
		srv := httptest.NewServer(f)
		real := &Real{Addr: srv.URL, Token: "root-test", Client: srv.Client()}
		rng := rand.New(rand.NewSource(5))
		checked := 0
		for i := 0; i < 60; i++ {
			b := make([]byte, RecSize*MaxRecs)
			rng.Read(b)
			ps := GenPolicies(b)
			qs := Queries(ps)
			if len(qs) == 0 {
				continue
			}
			want, _ := Local{}.Capabilities(ps, qs)
			got, err := real.Capabilities(ps, qs)
			if err != nil {
				t.Fatalf("nested=%v: %v", nested, err)
			}
			for _, q := range qs {
				checked++
				if !slices.Equal(got[q], want[q]) {
					t.Fatalf("nested=%v %s: %v != %v\n%s", nested, q, got[q], want[q], ps[0].HCL())
				}
			}
		}
		srv.Close()
		if checked < 500 {
			t.Fatalf("only %d probes crossed the wire", checked)
		}
		if len(f.policies) != 0 || len(f.tokens) != 0 || f.revoked == 0 {
			t.Fatalf("server not cleaned up: %d policies, %d tokens, %d revoked", len(f.policies), len(f.tokens), f.revoked)
		}
		if f.badHeader != 0 {
			t.Fatalf("%d requests without the token", f.badHeader)
		}
	}
}

func TestReal_ServerErrorIsAnErrorNotAnAnswer(t *testing.T) {
	f := &fakeVault{policies: map[string]string{}, tokens: map[string][]string{}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	real := &Real{Addr: srv.URL, Token: "wrong-token", Client: srv.Client()}
	if _, err := real.Capabilities(pol(st("a/b", "read")), []string{"a/b"}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v, want a 403 error", err)
	}
	if strings.Contains(err2s(real.Capabilities(pol(st("a/b", "read")), []string{"a/b"})), "wrong-token") {
		t.Fatal("token leaked into an error message")
	}
}

func err2s(_ map[string][]string, err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestFromEnv(t *testing.T) {
	t.Setenv(EnvAddr, "")
	if _, ok, err := FromEnv(); ok || err != nil {
		t.Fatalf("unset: ok=%v err=%v, want skip", ok, err)
	}
	t.Setenv(EnvAddr, "http://127.0.0.1:8200")
	t.Setenv(EnvToken, "")
	if _, ok, err := FromEnv(); !ok || err == nil {
		t.Fatalf("no token: ok=%v err=%v, want an error", ok, err)
	}
	t.Setenv(EnvToken, "x")
	if r, ok, err := FromEnv(); !ok || err != nil || r.Addr != "http://127.0.0.1:8200" {
		t.Fatalf("loopback: %+v ok=%v err=%v", r, ok, err)
	}
	t.Setenv(EnvAddr, "http://[::1]:8200")
	if _, _, err := FromEnv(); err != nil {
		t.Fatalf("::1: %v", err)
	}
	t.Setenv(EnvAddr, "https://vault.example.com:8200")
	if _, _, err := FromEnv(); err == nil {
		t.Fatal("a non-loopback address must be refused")
	}
	t.Setenv(EnvAllowRemote, "1")
	if _, _, err := FromEnv(); err != nil {
		t.Fatalf("explicit override refused: %v", err)
	}
}

// TestRealServer_AgreesWithLocal runs only with VAULT_ADDR set: it is the check of our in-repo
// evaluator against the product. A disagreement here is a defect in Local (or a version
// difference), not in accessplan.
func TestRealServer_AgreesWithLocal(t *testing.T) {
	real, ok, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Skip(SkipMessage)
	}
	rng := rand.New(rand.NewSource(int64(len(os.Args))))
	bad := 0
	for i := 0; i < 40 && bad < 5; i++ {
		b := make([]byte, RecSize*MaxRecs)
		rng.Read(b)
		ps := GenPolicies(b)
		qs := Queries(ps)
		if len(qs) == 0 {
			continue
		}
		want, _ := Local{}.Capabilities(ps, qs)
		got, err := real.Capabilities(ps, qs)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range qs {
			if !slices.Equal(got[q], want[q]) {
				bad++
				t.Errorf("%s: server %v, Local %v\n%s", q, got[q], want[q], func() string {
					var s string
					for _, p := range ps {
						s += p.HCL()
					}
					return s
				}())
			}
		}
	}
}

// parseForFake reads policy HCL the way the fake server's "policy engine" does: through the
// production parser, so what Real wrote on the wire is what gets evaluated.
func parseForFake(hcl string) []Stanza {
	var out []Stanza
	for _, b := range healthscan.ParsePolicyHCL(hcl) {
		out = append(out, Stanza{Path: b.Path, Caps: b.Capabilities})
	}
	return out
}
