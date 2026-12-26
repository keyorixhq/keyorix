package cmd

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// revokeRoleServer serves the lookups `machine revoke-role` makes and records the query of the
// DELETE (and whether one arrived at all).
type revokeRoleServer struct {
	*httptest.Server
	mu      sync.Mutex
	query   string
	deleted bool
}

func newRevokeRoleServer(t *testing.T) *revokeRoleServer {
	t.Helper()
	g := &revokeRoleServer{}
	g.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/projects":
			_, _ = fmt.Fprint(w, `{"data":{"projects":[{"id":3,"name":"infra"}]}}`)
		case r.URL.Path == "/api/v1/projects/3/machine-identities":
			_, _ = fmt.Fprint(w, `{"data":{"machine_identities":[{"id":11,"name":"claude-desktop","identity_type":"agent","state":"active"}]}}`)
		case r.URL.Path == "/api/v1/roles":
			_, _ = fmt.Fprint(w, `{"data":{"roles":[{"id":5,"name":"project_agent_static_values"}]}}`)
		case r.URL.Path == "/api/v1/projects/3/environments":
			_, _ = fmt.Fprint(w, `{"data":{"environments":[{"id":21,"name":"development"},{"id":22,"name":"production"}]}}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/projects/3/machine-identities/11/roles/5":
			g.mu.Lock()
			g.query, g.deleted = r.URL.RawQuery, true
			g.mu.Unlock()
			_, _ = fmt.Fprint(w, `{"data":{}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(g.Close)
	setMachineCreds(t, g.Server)
	return g
}

func (g *revokeRoleServer) removal() (query string, deleted bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.query, g.deleted
}

// runRevokeRole runs `machine revoke-role claude-desktop --project infra --role
// project_agent_static_values` with --environment set to env when env is not empty.
func runRevokeRole(t *testing.T, env string) error {
	t.Helper()
	machineRevokeRoleProjectName, machineRevokeRoleName = "infra", "project_agent_static_values"
	t.Cleanup(func() {
		machineRevokeRoleProjectName, machineRevokeRoleName, machineRevokeRoleEnv = "", "", ""
	})
	if env != "" {
		if err := machineRevokeRoleCmd.Flags().Set("environment", env); err != nil {
			t.Fatalf("set --environment: %v", err)
		}
	}
	return runMachineRevokeRole(machineRevokeRoleCmd, []string{"claude-desktop"})
}

// An environment-scoped grant is removed only by naming its environment: storage matches the
// scope exactly, so a project-wide removal answers "role not assigned" while the grant stays live.
func TestMachineRevokeRole_EnvironmentIsSentAsAQueryParameter(t *testing.T) {
	g := newRevokeRoleServer(t)
	if err := runRevokeRole(t, "production"); err != nil {
		t.Fatalf("revoke-role: %v", err)
	}
	query, deleted := g.removal()
	if !deleted {
		t.Fatal("no removal request reached the server")
	}
	if want := "environment_id=22"; query != want {
		t.Errorf("query = %q, want %q", query, want)
	}
}

// Without --environment the request is what it was before the flag existed: a project-wide
// removal with no environment_id at all.
func TestMachineRevokeRole_OmittingEnvironmentSendsNoEnvironmentID(t *testing.T) {
	g := newRevokeRoleServer(t)
	if err := runRevokeRole(t, ""); err != nil {
		t.Fatalf("revoke-role: %v", err)
	}
	query, deleted := g.removal()
	if !deleted {
		t.Fatal("no removal request reached the server")
	}
	if query != "" {
		t.Errorf("query = %q, want none", query)
	}
}

// An environment the project does not have is refused before any removal is sent, and the
// message names the valid ones.
func TestMachineRevokeRole_UnknownEnvironmentIsRefusedBeforeAnyDelete(t *testing.T) {
	g := newRevokeRoleServer(t)
	err := runRevokeRole(t, "staging")
	if err == nil {
		t.Fatal("want an error for an unknown environment")
	}
	for _, want := range []string{`"staging"`, "development", "production"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %q, want it to contain %q", err, want)
		}
	}
	if _, deleted := g.removal(); deleted {
		t.Error("a removal was sent for an unknown environment")
	}
}

// The success line names the environment as the server spells it, not as the user typed it
// (matching ignores case).
func TestMachineRevokeRole_SuccessLineNamesTheMatchedEnvironment(t *testing.T) {
	newRevokeRoleServer(t)
	out := captureStdout(t, func() {
		if err := runRevokeRole(t, "PRODUCTION"); err != nil {
			t.Fatalf("revoke-role: %v", err)
		}
	})
	if !strings.Contains(out, "environment 'production'") {
		t.Errorf("output = %q, want the matched name 'production'", out)
	}
}

// The grant side echoes the matched environment name too, not the typed spelling.
func TestMachineGrantRole_SuccessLineNamesTheMatchedEnvironment(t *testing.T) {
	newGrantRoleServer(t)
	out := captureStdout(t, func() {
		if err := runGrantRole(t, "PRODUCTION"); err != nil {
			t.Fatalf("grant-role: %v", err)
		}
	})
	if !strings.Contains(out, "environment 'production'") {
		t.Errorf("output = %q, want the matched name 'production'", out)
	}
}

// Both help texts tell the reader that an environment-scoped grant is revoked with the same
// --environment, since `machine roles` does not show the scope.
func TestMachineRoleHelpPairsGrantAndRevokeEnvironment(t *testing.T) {
	for name, long := range map[string]string{
		"grant-role":  machineGrantRoleCmd.Long,
		"revoke-role": machineRevokeRoleCmd.Long,
	} {
		if !strings.Contains(long, "--environment") {
			t.Errorf("%s help does not mention --environment: %q", name, long)
		}
	}
	if machineRevokeRoleCmd.Flags().Lookup("environment") == nil {
		t.Error("revoke-role has no --environment flag")
	}
}
