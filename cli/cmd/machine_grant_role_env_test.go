package cmd

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// grantRoleServer serves the lookups `machine grant-role` makes and records the body of the
// grant POST (and whether one arrived at all).
type grantRoleServer struct {
	*httptest.Server
	mu     sync.Mutex
	body   string
	posted bool
}

func newGrantRoleServer(t *testing.T) *grantRoleServer {
	t.Helper()
	g := &grantRoleServer{}
	g.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/projects":
			_, _ = fmt.Fprint(w, `{"data":{"projects":[{"id":3,"name":"infra"}]}}`)
		case r.URL.Path == "/api/v1/projects/3/machine-identities":
			_, _ = fmt.Fprint(w, `{"data":{"machine_identities":[{"id":11,"name":"claude-desktop","identity_type":"agent","state":"active"}]}}`)
		case r.URL.Path == "/api/v1/roles":
			_, _ = fmt.Fprint(w, `{"data":{"roles":[{"id":5,"name":"project_agent"}]}}`)
		case r.URL.Path == "/api/v1/projects/3/environments":
			_, _ = fmt.Fprint(w, `{"data":{"environments":[{"id":21,"name":"development"},{"id":22,"name":"production"}]}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/projects/3/machine-identities/11/roles":
			b, _ := io.ReadAll(r.Body)
			g.mu.Lock()
			g.body, g.posted = string(b), true
			g.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprint(w, `{"data":{}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(g.Close)
	setMachineCreds(t, g.Server)
	return g
}

func (g *grantRoleServer) grant() (body string, posted bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.body, g.posted
}

// runGrantRole runs `machine grant-role claude-desktop --project infra --role project_agent`
// with --environment set to env when env is not empty.
func runGrantRole(t *testing.T, env string) error {
	t.Helper()
	machineGrantRoleProjectName, machineGrantRoleName = "infra", "project_agent"
	t.Cleanup(func() {
		machineGrantRoleProjectName, machineGrantRoleName, machineGrantRoleEnv = "", "", ""
	})
	if env != "" {
		if err := machineGrantRoleCmd.Flags().Set("environment", env); err != nil {
			t.Fatalf("set --environment: %v", err)
		}
	}
	return runMachineGrantRole(machineGrantRoleCmd, []string{"claude-desktop"})
}

// --environment scopes the grant to one environment: its id goes in the request body as
// environment_id, the field the API already accepts.
func TestMachineGrantRole_EnvironmentIsSentInTheBody(t *testing.T) {
	g := newGrantRoleServer(t)
	if err := runGrantRole(t, "production"); err != nil {
		t.Fatalf("grant-role: %v", err)
	}
	body, posted := g.grant()
	if !posted {
		t.Fatal("no grant request reached the server")
	}
	if want := `{"environment_id":22,"role_id":5}`; body != want {
		t.Errorf("body = %s, want %s", body, want)
	}
}

// Without --environment the request is what it was before the flag existed: no environment_id
// key at all (omitting it means a project-wide grant, which 0 would also mean, but the bytes
// must not change).
func TestMachineGrantRole_OmittingEnvironmentKeepsTheRequestByteIdentical(t *testing.T) {
	g := newGrantRoleServer(t)
	if err := runGrantRole(t, ""); err != nil {
		t.Fatalf("grant-role: %v", err)
	}
	body, posted := g.grant()
	if !posted {
		t.Fatal("no grant request reached the server")
	}
	if want := `{"role_id":5}`; body != want {
		t.Errorf("body = %s, want %s", body, want)
	}
}

// An environment the project does not have is refused before any grant is sent, and the
// message names the valid ones.
func TestMachineGrantRole_UnknownEnvironmentIsRefusedNamingTheValidOnes(t *testing.T) {
	g := newGrantRoleServer(t)
	err := runGrantRole(t, "staging")
	if err == nil {
		t.Fatal("want an error for an unknown environment")
	}
	for _, want := range []string{`"staging"`, "development", "production"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %q, want it to contain %q", err, want)
		}
	}
	if _, posted := g.grant(); posted {
		t.Error("a grant was sent for an unknown environment")
	}
}
