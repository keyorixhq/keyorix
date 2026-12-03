//go:build vaultreal

package accessplan

// The real-Vault run: seeds a Vault or OpenBao dev server through its HTTP API with the policy
// and role shapes of this package's fixtures and edge-case tests, runs plan-access's reads and
// the planner, apply-access's Apply (against an in-memory writer: no Keyorix server is needed to
// judge the mapping) and audit-access's audit, and asserts the equivalence report: no migrated
// machine identity may read or write in Keyorix what Vault's own sys/capabilities-self denies the
// AppRole token it was migrated from.
//
// Not part of any CI job. Needs a THROWAWAY dev-mode server (it writes policies, AppRole roles
// and secrets whose names start with "kxrs-", and a KV v1 mount "kxrs-kv1/", and removes them
// afterwards on a best-effort basis). Address and token come from the environment, nothing is
// built in:
//
//	KEYORIX_TEST_VAULT_ADDR   e.g. the dev server's listen address
//	KEYORIX_TEST_VAULT_TOKEN  its root token
//
// Run: scripts/vault-migration-testbed/run-real.sh (starts a native dev server, runs this, cleans up),
// or by hand: GOWORK=off go -C migrate test -tags vaultreal -run TestVaultReal -count=1 -v ./internal/accessplan
// (GOWORK=off: the migrate module is not in the repository's go.work).
// Runbook: docs/migrate-from-vault.md, "Validating the access mapping against a real Vault".

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/migrate/internal/healthscan"
)

const rrPrefix = "kxrs-"

type rrVault struct {
	addr, token string
	hc          *http.Client
}

func rrFromEnv(t *testing.T) *rrVault {
	t.Helper()
	addr, token := os.Getenv("KEYORIX_TEST_VAULT_ADDR"), os.Getenv("KEYORIX_TEST_VAULT_TOKEN")
	if addr == "" || token == "" {
		t.Skip("KEYORIX_TEST_VAULT_ADDR and KEYORIX_TEST_VAULT_TOKEN are not set: this run needs a throwaway Vault/OpenBao dev server (see docs/migrate-from-vault.md, \"Validating the access mapping against a real Vault\")")
	}
	return &rrVault{addr: strings.TrimRight(addr, "/"), token: token, hc: &http.Client{Timeout: 30 * time.Second}}
}

// call sends one request with the given token (none when empty) and returns the status and body;
// a 2xx body is also decoded into out when out is not nil.
func (v *rrVault) call(t *testing.T, method, path, token string, body, out any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("encode %s %s: %v", method, path, err)
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, v.addr+"/v1/"+path, rd)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, path, err)
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := v.hc.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close() //nolint:errcheck
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if out != nil && resp.StatusCode/100 == 2 && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("decode %s %s: %v", method, path, err)
		}
	}
	return resp.StatusCode, raw
}

// admin is call with the run's own token; any non-2xx fails the test unless ok lists the status.
func (v *rrVault) admin(t *testing.T, method, path string, body, out any, ok ...int) {
	t.Helper()
	status, raw := v.call(t, method, path, v.token, body, out)
	if status/100 != 2 && !slices.Contains(ok, status) {
		t.Fatalf("%s %s: HTTP %d: %s", method, path, status, raw)
	}
}

// rrCase is one seeded principal: an AppRole role holding the listed policies.
type rrCase struct {
	name     string
	policies map[string]string // policy name suffix -> HCL; all are attached to the role.
	// wantGrant: the planner must propose at least one grant for it (a case that proves the run
	// is not vacuous); false: it must propose none (a Vault feature the mapping refuses).
	wantGrant bool
}

func rrCases() []rrCase {
	const prod = `path "secret/data/team-a/prod/*" { capabilities = ["read", "list"] }`
	return []rrCase{
		{"plain", map[string]string{"p": prod}, true},
		{"project-wide", map[string]string{"p": `path "secret/data/team-a/*" { capabilities = ["read"] }`}, true},
		{"write-only", map[string]string{"p": `path "secret/data/team-a/dev/*" { capabilities = ["create", "update"] }`}, true},
		{"kv1-mount", map[string]string{"p": `path "kxrs-kv1/team-b/prod/*" { capabilities = ["read"] }`}, true},
		{"commented-stanza", map[string]string{"p": "# path \"secret/data/team-a/prod/*\" { capabilities = [\"read\"] }\npath \"secret/data/team-a/dev/*\" { capabilities = [\"read\"] }\n"}, true},
		{"deny-plus-segment", map[string]string{"p": prod, "d": `path "secret/data/+/prod/db" { capabilities = ["deny"] }`}, false},
		{"deny-by-glob-in-second-policy", map[string]string{"p": prod, "d": `path "secret/data/team-a/prod/nested/*" { capabilities = ["deny"] }`}, false},
		{"deny-legacy-shorthand", map[string]string{"p": prod, "d": `path "secret/data/team-a/prod/db" { policy = "deny" }`}, false},
		{"deny-templated", map[string]string{"p": prod, "d": `path "secret/data/team-a/prod/{{identity.entity.name}}" { capabilities = ["deny"] }`}, false},
		{"parameters", map[string]string{"p": `path "secret/data/team-a/dev/*" {
  capabilities = ["create", "update"]
  allowed_parameters = { "data" = [] }
}`}, false},
		{"sudo-with-read", map[string]string{"p": `path "secret/data/team-a/prod/*" { capabilities = ["read", "sudo"] }`}, false},
		{"list-only", map[string]string{"p": `path "secret/data/team-a/prod/*" { capabilities = ["list"] }`}, false},
		{"patch-only", map[string]string{"p": `path "secret/data/team-a/prod/*" { capabilities = ["patch"] }`}, false},
	}
}

func (c rrCase) role() string { return rrPrefix + c.name }

func (c rrCase) policyNames() []string {
	var names []string
	for suffix := range c.policies {
		names = append(names, rrPrefix+c.name+"-"+suffix)
	}
	slices.Sort(names)
	return names
}

func rrSeed(t *testing.T, v *rrVault, cases []rrCase) {
	t.Helper()
	var mounts struct {
		Data map[string]struct {
			Type    string            `json:"type"`
			Options map[string]string `json:"options"`
		} `json:"data"`
	}
	v.admin(t, http.MethodGet, "sys/mounts", nil, &mounts)
	if m, ok := mounts.Data["secret/"]; !ok || m.Type != "kv" || m.Options["version"] != "2" {
		t.Fatalf("this run expects the dev server's KV v2 mount at secret/; sys/mounts has %+v", mounts.Data["secret/"])
	}
	v.admin(t, http.MethodPost, "sys/mounts/"+rrPrefix+"kv1", map[string]any{"type": "kv", "options": map[string]string{"version": "1"}}, nil, http.StatusBadRequest) // 400: already mounted by an earlier run.
	v.admin(t, http.MethodPost, "sys/auth/approle", map[string]any{"type": "approle"}, nil, http.StatusBadRequest)

	// Placeholder values (not secrets). The equivalence check compares the paths that exist: a
	// Keyorix grant reaches what was imported, and only existing secrets are imported. The KV
	// listing plan-access reads needs them too.
	for _, p := range rrSecrets() {
		if p.v1 {
			v.admin(t, http.MethodPost, p.path, map[string]string{"value": "placeholder"}, nil)
		} else {
			v.admin(t, http.MethodPost, p.path, map[string]any{"data": map[string]string{"value": "placeholder"}}, nil)
		}
	}

	for _, c := range cases {
		for suffix, hcl := range c.policies {
			v.admin(t, http.MethodPut, "sys/policies/acl/"+rrPrefix+c.name+"-"+suffix, map[string]string{"policy": hcl}, nil)
		}
		v.admin(t, http.MethodPost, "auth/approle/role/"+c.role(), map[string]any{"token_policies": c.policyNames()}, nil)
	}
	t.Cleanup(func() {
		for _, c := range cases {
			v.call(t, http.MethodDelete, "auth/approle/role/"+c.role(), v.token, nil, nil)
			for _, name := range c.policyNames() {
				v.call(t, http.MethodDelete, "sys/policies/acl/"+name, v.token, nil, nil)
			}
		}
		for _, p := range rrSecrets() {
			if !p.v1 {
				v.call(t, http.MethodDelete, strings.Replace(p.path, "/data/", "/metadata/", 1), v.token, nil, nil)
			}
		}
		v.call(t, http.MethodDelete, "sys/mounts/"+rrPrefix+"kv1", v.token, nil, nil)
	})
}

// rrToken logs in as the role through AppRole and returns its client token (never logged).
func rrToken(t *testing.T, v *rrVault, role string) string {
	t.Helper()
	var rid struct {
		Data struct {
			RoleID string `json:"role_id"`
		} `json:"data"`
	}
	v.admin(t, http.MethodGet, "auth/approle/role/"+role+"/role-id", nil, &rid)
	var sid struct {
		Data struct {
			SecretID string `json:"secret_id"`
		} `json:"data"`
	}
	v.admin(t, http.MethodPost, "auth/approle/role/"+role+"/secret-id", map[string]any{}, &sid)
	var login struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if status, raw := v.call(t, http.MethodPost, "auth/approle/login", "", map[string]string{"role_id": rid.Data.RoleID, "secret_id": sid.Data.SecretID}, &login); status != http.StatusOK || login.Auth.ClientToken == "" {
		t.Fatalf("AppRole login for %s: HTTP %d: %s", role, status, raw)
	}
	return login.Auth.ClientToken
}

// rrCapabilities asks Vault what token may do on path (sys/capabilities-self, one path).
func rrCapabilities(t *testing.T, v *rrVault, token, path string) []string {
	t.Helper()
	var out struct {
		Capabilities []string `json:"capabilities"`
		Data         struct {
			Capabilities []string `json:"capabilities"`
		} `json:"data"`
	}
	if status, raw := v.call(t, http.MethodPost, "sys/capabilities-self", token, map[string]any{"paths": []string{path}}, &out); status != http.StatusOK {
		t.Fatalf("sys/capabilities-self %s: HTTP %d: %s", path, status, raw)
	}
	if len(out.Capabilities) > 0 {
		return out.Capabilities
	}
	return out.Data.Capabilities
}

func TestVaultReal_PlanApplyAuditEquivalence(t *testing.T) {
	v := rrFromEnv(t)
	cases := rrCases()
	rrSeed(t, v, cases)

	projects := []ProjectRef{{ID: 1, Name: "team-a"}, {ID: 2, Name: "team-b"}}
	envs := map[int][]EnvironmentRef{1: {{ID: 10, Name: "prod"}, {ID: 11, Name: "dev"}}, 2: {{ID: 20, Name: "prod"}}}

	vc, err := healthscan.New(context.Background(), healthscan.Config{Addr: v.addr, Token: v.token}, io.Discard)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}

	// plan-access: the same reads and the same planner as the command.
	read := readVaultInputs(t, vc, projects)
	for _, w := range read.warnings {
		t.Logf("plan-access warning: %s", w)
	}
	mapper, err := NewPathMapper(projects, envs, read.mounts, nil)
	if err != nil {
		t.Fatal(err)
	}
	mapper.SetKVTree(read.tree)
	// Only this run's roles: a dev server holds nothing else, but a reused one might.
	in := read.in
	in.AppRoles = slices.DeleteFunc(slices.Clone(in.AppRoles), func(r healthscan.AppRoleRoleConfig) bool { return !strings.HasPrefix(r.Name, rrPrefix) })
	if len(in.AppRoles) != len(cases) {
		t.Fatalf("plan-access read %d seeded AppRole roles, want %d", len(in.AppRoles), len(cases))
	}
	plan := Build(in, mapper, "")
	t.Logf("plan:\n  %s", strings.Join(summarize(plan.Items), "\n  "))

	// apply-access: every Create item runs against an in-memory writer.
	w := &fakeWriter{}
	nGrants := 0
	for _, r := range Apply(context.Background(), plan.Items, w) {
		if r.Error != "" {
			t.Errorf("apply %s %s: %s", r.Item.Kind, r.Item.SourceRef, r.Error)
		}
		if r.Ran && r.Item.Kind == KindMachineRoleGrant {
			nGrants++
		}
	}
	if len(w.grants) != nGrants {
		t.Errorf("writer saw %d grants, apply reported %d", len(w.grants), nGrants)
	}

	// Equivalence, per migrated identity.
	grants := equivGrants(plan.Items)
	probes := rrProbes()
	covered := 0
	for _, c := range cases {
		machine := sanitizeIdentityName("vault-approle", c.role())
		got := grants[machine]
		if c.wantGrant && len(got) == 0 {
			t.Errorf("case %s: the planner proposed no grant, expected one (is the mapping or this run's seed wrong?)", c.name)
		}
		if !c.wantGrant && len(got) != 0 {
			t.Errorf("case %s: the planner proposed %+v for a policy shape the mapping must refuse", c.name, got)
		}
		token := rrToken(t, v, c.role())
		n, violations := equivViolations(got, probes, func(path string) []string { return rrCapabilities(t, v, token, path) })
		covered += n
		for _, line := range violations {
			t.Errorf("case %s: WIDER THAN VAULT: %s", c.name, line)
		}
	}
	if covered == 0 {
		t.Fatal("no probe was covered by any migrated grant: the equivalence check compared nothing")
	}

	// audit-access: nothing the current plan creates may be reported as a legacy widened grant.
	byMachine := map[string]bool{}
	for machine, gs := range grants {
		for _, g := range gs {
			byMachine[fmt.Sprintf("%s|%d|%d", machine, g.project, g.env)] = true
		}
	}
	for _, wg := range AuditWidenedGrants(in, mapper, "") {
		if byMachine[fmt.Sprintf("%s|%d|%d", wg.MachineName, wg.ProjectID, wg.EnvironmentID)] && !wg.AlsoGrantedByCurrentRules {
			t.Errorf("audit reports %s as widened, but the current plan creates that grant: %s", wg, wg.Reason)
		}
	}
}

// rrSecret is one seeded secret and the project/environment Keyorix routes it to by the default
// convention (first segment under the mount = project, second = environment).
type rrSecret struct {
	path         string
	project, env int
	v1           bool
}

func rrSecrets() []rrSecret {
	var out []rrSecret
	for _, name := range []string{"db", "api", "nested/deep"} {
		out = append(out,
			rrSecret{path: "secret/data/team-a/prod/" + name, project: 1, env: 10},
			rrSecret{path: "secret/data/team-a/dev/" + name, project: 1, env: 11},
			rrSecret{path: rrPrefix + "kv1/team-b/prod/" + name, project: 2, env: 20, v1: true},
		)
	}
	return out
}

// rrProbes is the path corpus both sides are asked about: every seeded secret.
func rrProbes() []equivProbe {
	var out []equivProbe
	for _, s := range rrSecrets() {
		out = append(out, equivProbe{path: s.path, project: s.project, env: s.env})
	}
	return out
}
