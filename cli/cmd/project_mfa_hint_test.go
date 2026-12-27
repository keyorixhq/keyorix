package cmd

import (
	"strings"
	"testing"
)

// TestProjectMFARequiredHasItsOwnNextStep: a 403 ProjectMFARequired (a project that
// requires MFA, read by a session without a confirmed second factor; since
// MFA-LIST-REST-1 also any secret list that returns a row of such a project) names
// the command that lifts it. Without a hint of its own the CLI fell back to the
// generic 403 advice "ask a project admin, or request access", which sends a user who
// already has access to ask for it again.
func TestProjectMFARequiredHasItsOwnNextStep(t *testing.T) {
	hint := nextStepHint(apiErrorBody{Error: "ProjectMFARequired"})
	if hint == "" || hint == statusHint("list secrets", 403) || strings.Contains(hint, "request access") {
		t.Fatalf("ProjectMFARequired has no specific next step (got %q)", hint)
	}
	for _, want := range []string{"keyorix mfa stepup", "keyorix mfa enroll"} {
		if !strings.Contains(hint, want) {
			t.Errorf("hint %q does not name %q", hint, want)
		}
	}
	if got := hintFor("list secrets", 403, apiErrorBody{Error: "ProjectMFARequired"}); got != hint {
		t.Errorf("hintFor does not use the ProjectMFARequired next step: got %q", got)
	}
}
