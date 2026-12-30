package cmd

import (
	"slices"
	"strings"
	"testing"
)

// CLI-HELP-TAILS-1 item 2 / CLI-LEGALHOLD-HELP-1: a legal hold does NOT block the login-attempt
// prune (a registered exemption: internal/core/guards/legal_hold_exempt_deleter_entry_prune_login_attempts_test.go).
// What it blocks are the five hold-ordered deleters of legal_hold_ordered_deleters_guard_test.go
// (PurgeAuditLogs, PurgeExpiredSoftDeletes, PurgeExpiredComplianceRecords, RemoveExpiredRoleGrants,
// RemoveExpiredShares), which are four jobs to an operator. cli/ is a separate module and cannot
// import internal/core, so the expected lists are spelled out here: changing the blocked set in core
// means changing both lists on purpose.
var (
	wantLegalHoldBlocked = []string{
		"audit-log retention purge",
		"soft-delete retention purge (users, projects, environments, secrets)",
		"data-retention purge (compliance records)",
		"JIT-expiry sweep (expired role grants and shares)",
	}
	wantLegalHoldRunning = []string{
		"login-attempt (rate-limit) pruning",
		"MFA step-up grant pruning",
		"password-history trimming when a user changes their password",
	}
)

func TestLegalHoldHelpListsExactlyTheBlockedJobs(t *testing.T) {
	if !slices.Equal(legalHoldBlockedJobs, wantLegalHoldBlocked) {
		t.Fatalf("legalHoldBlockedJobs = %q, want %q (update the core evidence in the PR too)", legalHoldBlockedJobs, wantLegalHoldBlocked)
	}
	if !slices.Equal(legalHoldRunningJobs, wantLegalHoldRunning) {
		t.Fatalf("legalHoldRunningJobs = %q, want %q", legalHoldRunningJobs, wantLegalHoldRunning)
	}

	for _, path := range []string{"legal-hold", "legal-hold place", "legal-hold lift", "legal-hold status"} {
		long := oneLine(findCommand(t, path).Long)
		lastBlocked := -1
		for _, name := range wantLegalHoldBlocked {
			i := strings.Index(long, name)
			if i < 0 {
				t.Errorf("%s --help does not list the blocked job %q:\n%s", path, name, long)
			}
			lastBlocked = max(lastBlocked, i)
		}
		// Only legal-hold and legal-hold place describe the jobs that keep running, and they
		// do so after the blocked list; lift and status must not mention them at all.
		listsRunning := path == "legal-hold" || path == "legal-hold place"
		for _, name := range wantLegalHoldRunning {
			i := strings.Index(long, name)
			switch {
			case listsRunning && i < 0:
				t.Errorf("%s --help does not name the still-running job %q:\n%s", path, name, long)
			case listsRunning && i < lastBlocked:
				t.Errorf("%s --help lists %q inside the blocked jobs, but a hold does not stop it:\n%s", path, name, long)
			case !listsRunning && i >= 0:
				t.Errorf("%s --help names %q, which it should only list as blocked jobs:\n%s", path, name, long)
			}
		}
	}

	// No text may claim a hold stops every purge: password-history trimming, login-attempt and
	// MFA step-up pruning run during a hold.
	for _, path := range []string{"legal-hold", "legal-hold place", "legal-hold lift", "legal-hold status"} {
		c := findCommand(t, path)
		for _, text := range []string{c.Short, c.Long} {
			low := strings.ToLower(oneLine(text))
			for _, bad := range []string{"all purge", "every purge", "login-prune"} {
				if strings.Contains(low, bad) {
					t.Errorf("%s help claims %q, which is not true of a hold:\n%s", path, bad, text)
				}
			}
		}
	}
}
