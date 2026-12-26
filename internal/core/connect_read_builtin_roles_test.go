package core

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
)

// connectReadBuiltinHolders are the built-in roles that list connect.read. Both
// are install-wide administrator roles assigned at the global scope. The Connect
// gate passes a caller holding connect.read in a connector's owning project
// (connect_read_gate.go), so a built-in project role that listed connect.read
// would hand every member of every project with that role Connect access on
// upgrade. Adding a role here is a decision (FABLE-INFOSEC-AUTHZ-1 D-A: nobody
// gains access by default), not a fixture update.
var connectReadBuiltinHolders = []string{"admin", "system_admin"}

// TestBuiltinRoles_ConnectReadOnlyOnGlobalAdmins fails when a built-in role other
// than connectReadBuiltinHolders lists connect.read, so no project role (project_*,
// the agent roles), editor, viewer or alert_operator gains Connect by default.
func TestBuiltinRoles_ConnectReadOnlyOnGlobalAdmins(t *testing.T) {
	t.Parallel()
	var holders []string
	for _, r := range defaultRoles {
		if slices.Contains(r.Permissions, permConnectRead) {
			holders = append(holders, r.Name)
		}
	}
	assert.ElementsMatch(t, connectReadBuiltinHolders, holders,
		"built-in roles listing connect.read changed; a project role holding it grants Connect to every member of the project (connect_read_gate.go) — this needs an explicit decision")
	for _, name := range []string{"project_admin", "project_developer", "project_viewer", "project_auditor", roleProjectAgent, roleProjectAgentStaticValues} {
		assert.NotContains(t, holders, name, "a built-in project role must not list connect.read")
	}
}
