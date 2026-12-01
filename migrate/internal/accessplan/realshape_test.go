package accessplan

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/keyorixhq/keyorix/migrate/internal/healthscan"
)

// Real-shape tests: the response bodies in testdata/vaultapi (see its README for where each
// comes from and which Vault version it follows) go through the healthscan readers and the
// accessplan builders exactly as `vault plan-access` runs them. The hand-built structs in the
// other tests skip the one step a real Vault exercises: decoding the API's JSON.

const fixtureRoot = "testdata/vaultapi"

// fixtureVault serves the response bodies of a scenario's directories (later directories win
// per route; see the README for the file naming). It records every request.
type fixtureVault struct {
	dirs []string

	mu       sync.Mutex
	requests []string
}

func (f *fixtureVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	list := r.URL.Query().Get("list") == "true"
	route := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/"), "/")
	label := "GET " + route
	if list {
		route += ".list"
		label = "LIST " + strings.TrimSuffix(route, ".list")
	}
	f.mu.Lock()
	f.requests = append(f.requests, label)
	f.mu.Unlock()

	for _, dir := range slices.Backward(f.dirs) {
		for _, variant := range []struct {
			suffix string
			status int
		}{{".403.json", http.StatusForbidden}, {".404.json", http.StatusNotFound}, {".json", http.StatusOK}} {
			body, err := os.ReadFile(filepath.Join(fixtureRoot, dir, filepath.FromSlash(route)+variant.suffix))
			if err != nil {
				continue
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(variant.status)
			_, _ = w.Write(body)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, `{"errors":[]}`)
}

func (f *fixtureVault) requested(label string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.requests, label)
}

func (f *fixtureVault) requestedPrefix(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.requests, func(l string) bool { return strings.Contains(l, " "+prefix) })
}

// realShapeRead is what plan-access's Vault half reads from a fixture scenario.
type realShapeRead struct {
	in       BuildInput
	mounts   []KVMountInfo
	tree     map[string]KVMountListing
	warnings []string
	vault    *fixtureVault
}

// readFixtureScenario serves the scenario's fixtures and reads them with readVaultInputs.
func readFixtureScenario(t *testing.T, projects []ProjectRef, dirs ...string) realShapeRead {
	t.Helper()
	fv := &fixtureVault{dirs: dirs}
	srv := httptest.NewServer(fv)
	t.Cleanup(srv.Close)
	vc, err := healthscan.New(context.Background(), healthscan.Config{Addr: srv.URL, Token: "fixture-token"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	out := readVaultInputs(t, vc, projects)
	out.vault = fv
	return out
}

// readVaultInputs mirrors readAccessInputs in migrate/cmd/vaultaccess_shared.go (that function
// sits in package cmd, which this package cannot import): the same healthscan calls in the same
// order, with the KV tree listing of listKVScopeTree. A change there must be reflected here; the
// fixtures only prove decoding and planning, not the wiring. The vaultreal run reads a real
// server through it too.
func readVaultInputs(t *testing.T, vc *healthscan.Client, projects []ProjectRef) realShapeRead {
	t.Helper()
	ctx := context.Background()
	var out realShapeRead
	warn := func(what string) { out.warnings = append(out.warnings, "could not read "+what) }

	kvRaw, status, err := healthscan.ListKVMounts(ctx, vc)
	if err != nil {
		t.Fatalf("ListKVMounts: %v", err)
	}
	if status == healthscan.StatusForbidden {
		warn("sys/mounts")
	}
	for _, m := range kvRaw {
		out.mounts = append(out.mounts, KVMountInfo{Path: m.Path, KVVersion: m.KVVersion})
	}

	policies, unreadable, status, err := healthscan.ListPolicies(ctx, vc)
	if err != nil {
		t.Fatalf("ListPolicies: %v", err)
	}
	if status == healthscan.StatusForbidden {
		warn("sys/policies/acl")
	}
	for _, name := range unreadable {
		warn("policy " + name)
		policies = append(policies, healthscan.Policy{Name: name, Unreadable: true})
	}
	out.in.Policies = policies

	out.in.AppRoles, _, _, status, err = healthscan.ListAppRoleRoleConfigs(ctx, vc)
	if err != nil {
		t.Fatalf("ListAppRoleRoleConfigs: %v", err)
	}
	if status == healthscan.StatusForbidden {
		warn("sys/auth (AppRole roles)")
	}
	out.in.KubernetesRoles, _, _, _, err = healthscan.ListKubernetesAuthRoleConfigs(ctx, vc)
	if err != nil {
		t.Fatalf("ListKubernetesAuthRoleConfigs: %v", err)
	}
	out.in.UserpassUsers, _, _, _, err = healthscan.ListUserpassUsers(ctx, vc)
	if err != nil {
		t.Fatalf("ListUserpassUsers: %v", err)
	}

	isProject := map[string]bool{}
	for _, p := range projects {
		isProject[p.Name] = true
	}
	out.tree = map[string]KVMountListing{}
	for _, mount := range kvRaw {
		rootKeys, status, err := healthscan.ListKVKeys(ctx, vc, mount, "")
		if err != nil {
			t.Fatalf("ListKVKeys %s: %v", mount.Path, err)
		}
		if status != healthscan.StatusOK && status != healthscan.StatusNotFound {
			out.warnings = append(out.warnings, fmt.Sprintf("could not list KV mount %s (HTTP %d)", mount.Path, status))
			out.tree[mount.Path] = KVMountListing{RootListed: false}
			continue
		}
		listing := KVMountListing{RootListed: true, Projects: map[string]KVProjectListing{}}
		for _, key := range rootKeys {
			name, isDir := strings.CutSuffix(key, "/")
			if !isProject[name] {
				continue
			}
			p := KVProjectListing{Listed: true}
			if isDir {
				envKeys, status, err := healthscan.ListKVKeys(ctx, vc, mount, key)
				if err != nil {
					t.Fatalf("ListKVKeys %s%s: %v", mount.Path, key, err)
				}
				if status != healthscan.StatusOK && status != healthscan.StatusNotFound {
					out.warnings = append(out.warnings, fmt.Sprintf("could not list %s%s (HTTP %d)", mount.Path, key, status))
					p.Listed = false
				} else {
					for _, k := range envKeys {
						p.Envs = append(p.Envs, strings.TrimSuffix(k, "/"))
					}
				}
			}
			listing.Projects[name] = p
		}
		out.tree[mount.Path] = listing
	}
	return out
}

func (r realShapeRead) build(t *testing.T, projects []ProjectRef, envs map[int][]EnvironmentRef, issuer string, pathMap ...string) Plan {
	t.Helper()
	m, err := NewPathMapper(projects, envs, r.mounts, pathMap)
	if err != nil {
		t.Fatal(err)
	}
	m.SetKVTree(r.tree)
	return Build(r.in, m, issuer)
}

// summarize renders a plan as one stable line per item: what a reviewer would read.
func summarize(items []Item) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		switch {
		case it.Outcome == Unmappable:
			out = append(out, fmt.Sprintf("unmappable %s [%s] %s", it.Kind, it.Category, it.SourceRef))
		case it.Kind == KindRole:
			implied := ""
			if len(it.ImpliedAccess) > 0 {
				implied = " implied=" + strings.Join(it.ImpliedAccess, ",")
			}
			out = append(out, fmt.Sprintf("%s role %s %v scope=%d/%d%s <- %s", it.Outcome, it.ProposedName, it.ProposedPermissions, it.ProposedProjectID, it.ProposedEnvironmentID, implied, it.SourceRef))
		case it.Kind == KindMachineIdentity:
			out = append(out, fmt.Sprintf("%s machine_identity %s type=%s <- %s", it.Outcome, it.ProposedName, it.ProposedIdentityType, it.SourceRef))
		case it.Kind == KindMachineRoleGrant:
			out = append(out, fmt.Sprintf("%s grant %s -> %s", it.Outcome, it.ProposedMachineRef, it.ProposedRoleRef))
		case it.Kind == KindOIDCBinding:
			out = append(out, fmt.Sprintf("%s oidc_binding %s iss=%s sub=%s", it.Outcome, it.ProposedMachineRef, it.ProposedOIDCIssuer, it.ProposedOIDCSubject))
		default:
			out = append(out, fmt.Sprintf("%s %s %s", it.Outcome, it.Kind, it.SourceRef))
		}
	}
	slices.Sort(out)
	return out
}

func assertLines(t *testing.T, got, want []string) {
	t.Helper()
	want = slices.Clone(want)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("plan differs\n got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

var (
	rsProjects = []ProjectRef{{ID: 1, Name: "team-a"}}
	rsEnvs     = map[int][]EnvironmentRef{1: {{ID: 10, Name: "prod"}, {ID: 11, Name: "dev"}}}
)

const rsIssuer = "https://kubernetes.example.test"

func TestRealShape_Scenarios(t *testing.T) {
	cases := []struct {
		name         string
		dirs         []string
		pathMap      []string
		want         []string
		wantWarnings []string
	}{
		{
			// KV v2 policy with data/ and metadata/ stanzas, the default policy attached, comments in
			// the HCL, extra envelope fields on every body. The metadata/ stanza is reported on its own
			// (Keyorix has no list-only permission) and, because it exists, the data/ grant adds no
			// implied access.
			name: "kv2-approle",
			dirs: []string{"kv2-approle"},
			want: []string{
				"create role vault-migrated-read [secrets.read] scope=1/10 <- policy:team-a-prod-ro path:secret/data/team-a/prod/*",
				"unmappable role [metadata-only] policy:team-a-prod-ro path:secret/metadata/team-a/prod/*",
				"create machine_identity vault-approle-ci type=service <- approle:ci",
				"create grant vault-approle-ci -> vault-migrated-read",
			},
		},
		{
			// "options":null and {"version":"1"} are both KV v1; the other two mounts list as empty
			// (404 with an empty errors array), so the policy's own mount is the only one holding
			// team-a/prod. The stanza lists, so only version metadata is implied.
			name: "kv1-mounts",
			dirs: []string{"kv1-mounts"},
			want: []string{
				"create role vault-migrated-read [secrets.read] scope=1/10 implied=read-version-metadata <- policy:kv1-team-a-prod path:kv1/team-a/prod/*",
				"create machine_identity vault-approle-legacy-app type=service <- approle:legacy-app",
				"create grant vault-approle-legacy-app -> vault-migrated-read",
			},
		},
		{
			// A 403 listing secret/ means nothing proves it is empty at team-a/prod: fail closed.
			name:         "kv-listing-denied",
			dirs:         []string{"kv1-mounts", "kv-listing-denied"},
			want:         []string{"unmappable role [cross-mount-scope] policy:kv1-team-a-prod path:kv1/team-a/prod/*"},
			wantWarnings: []string{"could not list KV mount secret/ (HTTP 403)"},
		},
		{
			// 403 on the policy list: no policy is read, so the role resolves to no grants.
			name:         "policy-list-denied",
			dirs:         []string{"kv2-approle", "policy-list-denied"},
			want:         []string{},
			wantWarnings: []string{"could not read sys/policies/acl"},
		},
		{
			// A policy Vault lists but answers 403 on may hold a deny: the role's other policy is not
			// migrated without it (the 403 body is Vault's {"errors":[...]}).
			name: "unreadable-deny-policy",
			dirs: []string{"kv2-approle", "unreadable-deny-policy"},
			want: []string{
				"unmappable role [deny-overlap] policy:deny-prod",
				"unmappable role [deny-overlap] policy:team-a-prod-ro path:secret/data/team-a/prod/*",
				"unmappable role [deny-overlap] policy:team-a-prod-ro path:secret/metadata/team-a/prod/*",
			},
			wantWarnings: []string{"could not read policy deny-prod"},
		},
		{
			// A role read that carries only the legacy "policies" field is not seen as holding any
			// policy: nothing is proposed (never a wider grant), and nothing is reported either.
			name: "legacy-policies-field",
			dirs: []string{"kv2-approle", "legacy-policies-field"},
			want: []string{},
		},
		{
			name: "k8s-auth",
			dirs: []string{"kv2-approle", "k8s-auth"},
			want: []string{
				"create role vault-migrated-read [secrets.read] scope=1/10 <- policy:team-a-prod-ro path:secret/data/team-a/prod/*",
				"unmappable role [metadata-only] policy:team-a-prod-ro path:secret/metadata/team-a/prod/*",
				"create machine_identity vault-k8s-api-prod-ns-api type=k8s <- k8s-auth:api sa:prod-ns/api",
				"create oidc_binding vault-k8s-api-prod-ns-api iss=" + rsIssuer + " sub=system:serviceaccount:prod-ns:api",
				"create grant vault-k8s-api-prod-ns-api -> vault-migrated-read",
				"unmappable oidc_binding [wildcard-identity] k8s-auth:every-sa",
				// A role bound by namespace selector names no namespace: reported, not dropped.
				"unmappable oidc_binding [wildcard-identity] k8s-auth:selector-only",
			},
		},
		{
			// userpass is reported and never migrated. The LDAP group and the token role attach the
			// same policy in Vault but are not read at all (see TestRealShape_UnreadAuthMethods).
			name: "other-auth-methods",
			dirs: []string{"kv2-approle", "other-auth-methods"},
			want: []string{
				"unmappable machine_identity [userpass] userpass:auth/userpass/operator",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			read := readFixtureScenario(t, rsProjects, tc.dirs...)
			plan := read.build(t, rsProjects, rsEnvs, rsIssuer, tc.pathMap...)
			assertLines(t, summarize(plan.Items), tc.want)
			for _, w := range tc.wantWarnings {
				if !slices.ContainsFunc(read.warnings, func(got string) bool { return strings.Contains(got, w) }) {
					t.Errorf("warnings = %q, want one containing %q", read.warnings, w)
				}
			}
			if len(tc.wantWarnings) == 0 && len(read.warnings) > 0 {
				t.Errorf("unexpected warnings %q", read.warnings)
			}
		})
	}
}

// LDAP groups and token roles can attach the same policies in Vault, but ADR-114 maps only
// AppRole, Kubernetes and userpass: the reader never asks for them, so whatever access they give
// is simply not migrated (narrower than Vault, never wider). The planner must also not invent an
// item for them. Pinned so that adding a reader for them is a visible decision.
func TestRealShape_UnreadAuthMethods(t *testing.T) {
	read := readFixtureScenario(t, rsProjects, "kv2-approle", "other-auth-methods")
	plan := read.build(t, rsProjects, rsEnvs, rsIssuer)
	for _, it := range plan.Items {
		if strings.Contains(it.SourceRef, "ldap") || strings.Contains(it.SourceRef, "platform-admins") || strings.Contains(it.SourceRef, "batch-reader") {
			t.Fatalf("item %+v came from an auth method this tool does not read", it)
		}
	}
	for _, prefix := range []string{"auth/ldap", "auth/token/roles"} {
		if read.vault.requestedPrefix(prefix) {
			t.Fatalf("plan-access read %s: only AppRole, Kubernetes and userpass are mapped (requests: %v)", prefix, read.vault.requests)
		}
	}
}

// The reader must only ever GET or LIST: a fixture server that answered writes would hide a
// regression, so the requests it saw are checked for the two read verbs' routes only.
func TestRealShape_ReadsOnlyTheDocumentedRoutes(t *testing.T) {
	read := readFixtureScenario(t, rsProjects, "kv2-approle")
	for _, want := range []string{"GET sys/mounts", "LIST sys/policies/acl", "GET sys/auth", "LIST auth/approle/role", "GET auth/approle/role/ci", "LIST secret/metadata"} {
		if !read.vault.requested(want) {
			t.Errorf("plan-access never issued %q (requests: %v)", want, read.vault.requests)
		}
	}
}
