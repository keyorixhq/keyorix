package startup

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// writeAutoFixConfig writes a config that asks for the file-permission check
// and its auto-fix, with a local database file at mode dbMode.
func writeAutoFixConfig(t *testing.T, dbMode os.FileMode) (cfgPath, dbPath string) {
	t.Helper()
	dir := t.TempDir()
	dbPath = filepath.Join(dir, "secrets.db")
	require.NoError(t, os.WriteFile(dbPath, nil, 0o600))
	require.NoError(t, os.Chmod(dbPath, dbMode))
	cfgPath = filepath.Join(dir, "keyorix.yaml")
	content := fmt.Sprintf(`storage:
  type: local
  database:
    path: %s
  encryption:
    enabled: false
security:
  enable_file_permission_check: true
  auto_fix_file_permissions: true
`, dbPath)
	require.NoError(t, os.WriteFile(cfgPath, []byte(content), 0o600))
	return cfgPath, dbPath
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	return info.Mode().Perm()
}

// ValidateStartupReadOnly (admin diagnose) reports a 0644 database even when the
// config asks for auto-fix, and leaves the file as it found it.
func TestValidateStartupReadOnly_ReportsInsteadOfFixing(t *testing.T) {
	for _, tolerant := range []bool{false, true} {
		cfgPath, dbPath := writeAutoFixConfig(t, 0o644)
		_, err := ValidateStartupReadOnly(cfgPath, tolerant)
		require.Error(t, err, "tolerant=%v", tolerant)
		require.Contains(t, err.Error(), dbPath)
		require.Equal(t, os.FileMode(0o644), fileMode(t, dbPath), "tolerant=%v: read-only validation changed the file", tolerant)
	}
}

// The control: the same config through ValidateStartup fixes the mode, so the
// test above fails if the read-only flag stops reaching the fix decision.
func TestValidateStartupReadOnly_ControlBootFixes(t *testing.T) {
	cfgPath, dbPath := writeAutoFixConfig(t, 0o644)
	_, err := ValidateStartup(cfgPath, false)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fileMode(t, dbPath))
}

func TestValidateStartupReadOnly_PassesOnSecureFiles(t *testing.T) {
	cfgPath, _ := writeAutoFixConfig(t, 0o600)
	_, err := ValidateStartupReadOnly(cfgPath, false)
	require.NoError(t, err)
}
