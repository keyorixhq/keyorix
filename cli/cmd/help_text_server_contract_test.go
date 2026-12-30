package cmd

import (
	"strings"
	"testing"
)

// oneLine joins hard-wrapped help text so a phrase split by a newline still matches.
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// CLI-HELP-TAILS-1 item 1: the server refuses --never-expires for an agent identity (HTTP 400,
// INFOSEC-MCP-AUDIT-1) and caps an agent token at 90 days (requireAgentTokenLifetime,
// AGENT_TOKEN_MAX_DAYS in the web panel). The help and the usage error must say so.
func TestMachineTokenIssueHelpNamesTheAgentCeiling(t *testing.T) {
	c := findCommand(t, "machine token issue")
	long := oneLine(c.Long)
	for _, want := range []string{
		"agent identity",
		"at most 90 days",
		"--never-expires is refused",
	} {
		if !strings.Contains(long, want) {
			t.Errorf("machine token issue --help lacks %q:\n%s", want, long)
		}
	}
	for _, flag := range []string{"never-expires", "expires-in-days"} {
		f := c.Flags().Lookup(flag)
		if f == nil {
			t.Fatalf("machine token issue has no --%s", flag)
		}
		if !strings.Contains(f.Usage, "agent") || !strings.Contains(f.Usage, "90") {
			t.Errorf("--%s help does not state the agent identity 90-day ceiling: %q", flag, f.Usage)
		}
	}
}

func TestMachineTokenIssueUsageErrorNamesTheAgentCeiling(t *testing.T) {
	old := machineTokenIssueExpiryDays
	oldName := machineTokenIssueName
	t.Cleanup(func() { machineTokenIssueExpiryDays, machineTokenIssueName = old, oldName })
	machineTokenIssueName = "ci"
	machineTokenIssueExpiryDays = -1
	err := runMachineTokenIssue(findCommand(t, "machine token issue"), []string{"ci"})
	if err == nil {
		t.Fatal("a negative --expires-in-days was accepted")
	}
	msg := err.Error()
	if !strings.Contains(msg, "agent") || !strings.Contains(msg, "90") {
		t.Errorf("the --expires-in-days usage error does not mention the agent ceiling: %q", msg)
	}
}
