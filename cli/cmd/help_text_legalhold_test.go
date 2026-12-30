package cmd

import (
	"strings"
	"testing"
)

// CLI-HELP-TAILS-1 item 2: a legal hold does NOT block the login-attempt prune (a registered
// exemption: internal/core/guards/legal_hold_exempt_deleter_entry_prune_login_attempts_test.go).
// What it blocks are the five hold-ordered deleters of legal_hold_ordered_deleters_guard_test.go.
func TestLegalHoldHelpNamesTheJobsItReallyBlocks(t *testing.T) {
	long := oneLine(findCommand(t, "legal-hold").Long)
	if strings.Contains(long, "login-prune") {
		t.Errorf("legal-hold --help still says the hold blocks the login prune, which is exempt:\n%s", long)
	}
	for _, want := range []string{
		"audit-log", "retention purge", "data-retention", "JIT", "login-attempt",
	} {
		if !strings.Contains(long, want) {
			t.Errorf("legal-hold --help does not mention %q:\n%s", want, long)
		}
	}
}
