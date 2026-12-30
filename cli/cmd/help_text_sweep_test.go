package cmd

import (
	"strings"
	"testing"
)

// CLI-HELP-TAILS-1 item 4 (sweep). Each test pins one sentence the server contradicted.

// minimum_cli_version was removed (CLI-VERSION-SIGNAL-1, ADR-108 Amendment 2): the server
// publishes only api_version and the CLI never refuses because of a version.
func TestDoctorHelpDoesNotPromiseAMinimumCLIVersion(t *testing.T) {
	long := oneLine(findCommand(t, "doctor").Long)
	if strings.Contains(long, "minimum CLI version") {
		t.Errorf("doctor --help still lists a minimum CLI version check; the server no longer publishes one:\n%s", long)
	}
	if !strings.Contains(long, "API version") {
		t.Errorf("doctor --help no longer names the API version check:\n%s", long)
	}
}

// A user under a forced password reset is confined by server/middleware.EnforceAccountSetup:
// change-password, plus GET /api/v1/auth/profile (setupAlwaysAllowedRoutes). "Every endpoint
// except change-password" was too strong.
func TestForcePasswordResetHelpNamesTheProfileRead(t *testing.T) {
	long := oneLine(findCommand(t, "user force-password-reset").Long)
	if !strings.Contains(long, "profile") {
		t.Errorf("user force-password-reset --help does not say the restricted session may still read its own profile:\n%s", long)
	}
}
