package cmd

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

const agentAdminRoleBody = `{"error":"PermissionDenied","message":"an agent identity cannot hold an administrative role; grant project_agent and, where a static value is needed, project_agent_static_values"}`

// Granting an administrative role to an agent identity: the caller has the permission, the
// target type cannot hold the role. The server's reason is printed and the generic "ask a
// project admin" hint is not.
func TestMachineGrantRole_AgentAdminRoleRefusalHasNoGenericHint(t *testing.T) {
	for name, body := range map[string]string{
		"administrative role":       agentAdminRoleBody,
		"administrative permission": `{"error":"PermissionDenied","message":"cannot add role.assign to role \"ops\": the role is held by 1 agent identity and an agent identity cannot hold an administrative permission; remove the role from those agents first, or add the permission to a role no agent holds"}`,
	} {
		t.Run(name, func(t *testing.T) {
			err := machineGrantRoleStatusError("grant machine role", http.StatusForbidden, []byte(body))
			if err == nil {
				t.Fatal("want an error")
			}
			msg := err.Error()
			if !strings.Contains(msg, "an agent identity cannot hold an administrative") || !strings.Contains(msg, "(HTTP 403)") {
				t.Errorf("err = %q, want the server's reason and the status", msg)
			}
			for _, bad := range []string{"ask a project admin", "request access", "Next step"} {
				if strings.Contains(msg, bad) {
					t.Errorf("err = %q, must not contain %q", msg, bad)
				}
			}
			if exitCodeOf(err) != exitPermission {
				t.Errorf("exit code = %d, want %d", exitCodeOf(err), exitPermission)
			}
		})
	}
}

// An ordinary 403 on grant-role keeps the generic hint, with or without a message.
func TestMachineGrantRole_OrdinaryForbiddenKeepsGenericHint(t *testing.T) {
	for _, body := range []string{
		`{"error":"PermissionDenied","message":"insufficient permissions"}`,
		`{"error":"PermissionDenied","message":"machine identity privilege ceiling exceeded"}`,
		``,
	} {
		err := machineGrantRoleStatusError("grant machine role", http.StatusForbidden, []byte(body))
		if err == nil || !strings.Contains(err.Error(), "ask a project admin") {
			t.Errorf("body %q: err = %v, want the generic hint", body, err)
		}
	}
}

// A non-403 status is untouched even when the text matches.
func TestMachineGrantRole_AgentTextOnOtherStatusIsUnchanged(t *testing.T) {
	err := machineGrantRoleStatusError("grant machine role", http.StatusBadRequest, []byte(agentAdminRoleBody))
	if err == nil || exitCodeOf(err) != exitFailure {
		t.Fatalf("err = %v (exit %d)", err, exitCodeOf(err))
	}
}

// The matched texts are the ones the server sends: cli is a separate module, so this reads the
// server's source. It fails when core.ErrAgentAdminRoleDenied or ErrAgentRoleWideningDenied is
// reworded without the CLI.
func TestAgentRefusalTextsMatchTheServer(t *testing.T) {
	src, err := os.ReadFile("../../internal/core/machine_agent_identity.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, reason := range agentRefusalTexts {
		if !strings.Contains(string(src), reason) {
			t.Errorf("internal/core/machine_agent_identity.go no longer contains %q", reason)
		}
	}
}
