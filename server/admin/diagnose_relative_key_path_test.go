// diagnose_relative_key_path_test.go -- DIAGNOSE-BOOT-PARITY-1 item 3: boot
// refuses a start from another directory than the config's when a key path is
// relative (#4249, server/main.go CheckRelativeKeyPathBase); diagnose says so
// with the same text instead of reading the wrong files.
//
// Not t.Parallel(): package convention (chdirTest, configPathFlag, os.Stdout).
package admin

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

// writeDiagnoseConfig writes keyorix.yaml into dir (a local SQLite config with
// the given encryption block and extra top-level YAML) and points diagnose at it.
func writeDiagnoseConfig(t *testing.T, dir, encryptionYAML, extraYAML string) string {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	cfgPath := filepath.Join(dir, "keyorix.yaml")
	content := fmt.Sprintf(`storage:
  type: local
  database:
    path: %s
  encryption:
%s
%s`, filepath.Join(dir, "secrets.db"), encryptionYAML, extraYAML)
	require.NoError(t, os.WriteFile(cfgPath, []byte(content), 0o600))
	orig := configPathFlag
	t.Cleanup(func() { configPathFlag = orig })
	configPathFlag = cfgPath
	return cfgPath
}

func TestDiagnose_RefusesRelativeKeyPathFromAnotherDirectory(t *testing.T) {
	t.Setenv("KEYORIX_MASTER_PASSWORD", keyLockTestPassphrase)
	cfgDir := t.TempDir()
	cfgPath := writeDiagnoseConfig(t, cfgDir, "    enabled: true\n    dek_path: dek.key\n    salt_path: kek.salt", "")
	chdirTest(t, t.TempDir()) // not the config's directory

	cfg, err := config.Load(cfgPath)
	require.NoError(t, err)
	want := cfg.Storage.Encryption.CheckRelativeKeyPathBase(".")
	require.Error(t, want, "premise: boot refuses this start")

	out, _ := captureStdout(t, func() error { return runAdminDiagnose(diagnoseCmd, nil) })
	require.Contains(t, out, "[FAIL] relative key path base: "+want.Error())
}

func TestDiagnose_RelativeKeyPathFromTheConfigDirectoryIsFine(t *testing.T) {
	t.Setenv("KEYORIX_MASTER_PASSWORD", keyLockTestPassphrase)
	cfgDir := t.TempDir()
	writeDiagnoseConfig(t, cfgDir, "    enabled: true\n    dek_path: dek.key\n    salt_path: kek.salt", "")
	chdirTest(t, cfgDir)

	out, _ := captureStdout(t, func() error { return runAdminDiagnose(diagnoseCmd, nil) })
	require.Contains(t, out, "[ OK ] relative key path base")
	require.NotContains(t, out, "[FAIL] relative key path base")
}
