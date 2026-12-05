// diagnose_file_permissions_test.go -- DIAGNOSE-BOOT-PARITY-1 item 3: boot's
// "key file security" and "secret file security" refusals are [FAIL] lines in
// diagnose with boot's text.
//
// Not t.Parallel(): package convention (chdirTest, configPathFlag, os.Stdout).
package admin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

func TestDiagnose_RefusesKeyMaterialReadableByOthers(t *testing.T) {
	t.Setenv("KEYORIX_MASTER_PASSWORD", keyLockTestPassphrase)
	dir := t.TempDir()
	writeDiagnoseConfig(t, dir, "    enabled: true\n    dek_path: dek.key\n    salt_path: kek.salt", "")
	chdirTest(t, dir)
	require.NoError(t, os.WriteFile("dek.key", make([]byte, 60), 0o644))
	require.NoError(t, os.WriteFile("kek.salt", make([]byte, 32), 0o600))
	require.NoError(t, os.Chmod("dek.key", 0o644))

	out, _ := captureStdout(t, func() error { return runAdminDiagnose(diagnoseCmd, nil) })
	require.Contains(t, out, "[FAIL] key file security: key material is readable beyond its owner: dek.key (mode 644)")
	require.Contains(t, out, "refusing to start")
}

func TestDiagnose_KeyMaterialWithOwnerOnlyModeIsFine(t *testing.T) {
	t.Setenv("KEYORIX_MASTER_PASSWORD", keyLockTestPassphrase)
	dir := t.TempDir()
	writeDiagnoseConfig(t, dir, "    enabled: true\n    dek_path: dek.key\n    salt_path: kek.salt", "")
	chdirTest(t, dir)
	require.NoError(t, os.WriteFile("dek.key", make([]byte, 60), 0o600))
	require.NoError(t, os.WriteFile("kek.salt", make([]byte, 32), 0o600))

	out, _ := captureStdout(t, func() error { return runAdminDiagnose(diagnoseCmd, nil) })
	require.Contains(t, out, "[ OK ] key file security")
	require.NotContains(t, out, "[FAIL] key file security")
}

func TestDiagnose_RefusesSecretFileReadableByOthers(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeDiagnoseConfig(t, dir, "    enabled: false", "")
	chdirTest(t, dir)
	secret := filepath.Join(dir, "token")
	require.NoError(t, os.WriteFile(secret, []byte("a-bootstrap-token-0123456789abcdef0123\n"), 0o644))
	require.NoError(t, os.Chmod(secret, 0o644))
	t.Setenv("KEYORIX_BOOTSTRAP_TOKEN_FILE", secret)

	cfg, err := config.Load(cfgPath)
	require.NoError(t, err)
	_, want := cfg.EnforceSecretFilePermissions()
	require.Error(t, want, "premise: boot refuses a world-readable secret file")

	out, _ := captureStdout(t, func() error { return runAdminDiagnose(diagnoseCmd, nil) })
	require.Contains(t, out, "[FAIL] secret file security: "+want.Error())
}
