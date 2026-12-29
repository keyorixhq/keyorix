package cmd

import (
	"strings"
	"testing"
)

// The admin password can come from KEYORIX_ADMIN_PASSWORD or from the file named by
// KEYORIX_ADMIN_PASSWORD_FILE (the no-prompt form for scripts). The help and the
// next-step hint must name both, as the missing-password error and the secret-flag
// refusal already do.
func TestSystemInitHelpNamesAdminPasswordFile(t *testing.T) {
	const fileVar = "KEYORIX_ADMIN_PASSWORD_FILE"

	if !strings.Contains(systemInitCmd.Long, fileVar) {
		t.Errorf("system init long help does not name %s", fileVar)
	}
	if f := systemInitCmd.Flags().Lookup("admin-password"); f == nil || !strings.Contains(f.Usage, fileVar) {
		t.Errorf("--admin-password usage does not name %s", fileVar)
	}
	if hint := systemInitValidationHint("password"); !strings.Contains(hint, fileVar) {
		t.Errorf("password next-step hint does not name %s: %q", fileVar, hint)
	}
}
