// diagnose_key_file_set_test.go -- DIAGNOSE-BOOT-PARITY-1 item 3: boot's
// "key file consistency" refusal (a partial key set, or an interrupted restore)
// is a [FAIL] line in diagnose with boot's text.
//
// Not t.Parallel(): package convention (chdirTest, configPathFlag, os.Stdout).
package admin

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/keyfiles"
)

func TestDiagnose_RefusesPartialKeySet(t *testing.T) {
	t.Setenv("KEYORIX_MASTER_PASSWORD", keyLockTestPassphrase)
	dir := t.TempDir()
	cfgPath := writeDiagnoseConfig(t, dir, "    enabled: true\n    dek_path: dek.key\n    salt_path: kek.salt", "")
	chdirTest(t, dir)
	require.NoError(t, os.WriteFile("kek.salt", make([]byte, 32), 0o600)) // the salt without its wrapped DEK

	cfg, err := config.Load(cfgPath)
	require.NoError(t, err)
	want := keyfiles.VerifyKeySetConsistency(&cfg.Storage.Encryption, ".")
	require.Error(t, want, "premise: boot refuses a partial key set")

	out, _ := captureStdout(t, func() error { return runAdminDiagnose(diagnoseCmd, nil) })
	require.Contains(t, out, "[FAIL] key file consistency: "+want.Error())
}

func TestDiagnose_NoKeysYetIsNotAConsistencyRefusal(t *testing.T) {
	t.Setenv("KEYORIX_MASTER_PASSWORD", keyLockTestPassphrase)
	dir := t.TempDir()
	writeDiagnoseConfig(t, dir, "    enabled: true\n    dek_path: dek.key\n    salt_path: kek.salt", "")
	chdirTest(t, dir)

	out, _ := captureStdout(t, func() error { return runAdminDiagnose(diagnoseCmd, nil) })
	require.Contains(t, out, "[ OK ] key file consistency")
	require.NotContains(t, out, "[FAIL] key file consistency")
}
