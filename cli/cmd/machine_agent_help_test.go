package cmd

import (
	"os"
	"strings"
	"testing"
)

// agentHelpRoles are the two built-in agent roles the machine help names.
var agentHelpRoles = []string{"project_agent", "project_agent_static_values"}

// ADR-061 Amendment 1 (A1), in the words of docs/howto-enable-mcp.md (#5878): `--help` of the
// commands that create and grant an agent identity says that an agent does not receive a value
// unless an administrator grants project_agent_static_values, and that the grant is not
// per secret. It states nothing about leases: the merged docs do not describe them yet.
func TestMachineHelpStatesTheAgentValueGrant(t *testing.T) {
	for path, wants := range map[string][]string{
		"machine": {
			"does not receive secret values by default",
			"when it asks for the value the server refuses",
			"project_agent_static_values",
		},
		"machine create": {
			"--type agent",
			"does not receive secret values by default",
			"cannot be given an administrative role",
			"project_agent_static_values",
		},
		"machine grant-role": {
			"project_agent` lets it list the project's secrets and read their metadata but does not release a value",
			"project_agent_static_values` is the explicit release grant",
			"every static secret in the project that the identity may read, not one",
			"cannot be given an administrative role",
		},
	} {
		t.Run(path, func(t *testing.T) {
			long := strings.Join(strings.Fields(findCommand(t, path).Long), " ")
			for _, want := range wants {
				if !strings.Contains(long, want) {
					t.Errorf("%s --help does not contain %q:\n%s", path, want, long)
				}
			}
		})
	}
}

// The role names the help tells a reader to grant are the ones the server seeds: cli is a
// separate module, so this reads the server's source, like TestAgentRefusalTextsMatchTheServer.
func TestMachineHelpAgentRoleNamesMatchTheServer(t *testing.T) {
	src, err := os.ReadFile("../../internal/core/rbac_agent_roles_reconcile.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range agentHelpRoles {
		if !strings.Contains(string(src), `"`+role+`"`) {
			t.Errorf("internal/core/rbac_agent_roles_reconcile.go no longer defines the role %q the help names", role)
		}
		if !strings.Contains(findCommand(t, "machine grant-role").Long, role) {
			t.Errorf("machine grant-role --help does not name %q", role)
		}
	}
}
