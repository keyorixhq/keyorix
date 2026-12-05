// diagnose_scim_token_test.go -- DIAGNOSE-BOOT-PARITY-1 item 3: boot's "scim"
// refusal (#3397: a SCIM bearer token that is obviously not random) is a [FAIL]
// line in diagnose, and the ADR-112 upgrade grace softens it to [WARN] the way
// it does at boot.
//
// Not t.Parallel(): package convention (chdirTest, configPathFlag, os.Stdout).
package admin

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

func loadDiagnoseTestConfig(t *testing.T, path string) *config.Config {
	t.Helper()
	cfg, err := config.Load(path)
	require.NoError(t, err)
	return cfg
}

func writeSCIMDiagnoseConfig(t *testing.T, token string) string {
	t.Helper()
	dir := t.TempDir()
	chdirTest(t, dir)
	t.Setenv("KEYORIX_SCIM_TOKEN", "") // the env var wins over the file
	return writeDiagnoseConfig(t, dir, "    enabled: false", "scim:\n  enabled: true\n  token: \""+token+"\"\n")
}

func TestDiagnose_RefusesWeakSCIMToken(t *testing.T) {
	for name, token := range map[string]string{
		"under the 20-byte floor": "short-token",
		"one repeated byte":       "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	} {
		t.Run(name, func(t *testing.T) {
			writeSCIMDiagnoseConfig(t, token)
			out, _ := captureStdout(t, func() error { return runAdminDiagnose(diagnoseCmd, nil) })
			require.Contains(t, out, "[FAIL] scim: ", "output:\n%s", out)
		})
	}
}

func TestDiagnose_StrongSCIMTokenAndSCIMOffAreFine(t *testing.T) {
	writeSCIMDiagnoseConfig(t, "h7Qz9vLk2Xw4Rb8Nc1Yt6Pm3Jd5Fg0Sa")
	out, _ := captureStdout(t, func() error { return runAdminDiagnose(diagnoseCmd, nil) })
	require.Contains(t, out, "[ OK ] scim")
	require.NotContains(t, out, "[FAIL] scim")
}

func TestDiagnose_WeakShapeSCIMTokenIsGracedOnAnUpgradedInstall(t *testing.T) {
	// Passes the length floor but has too few distinct bytes: the shape check,
	// which the upgrade grace softens. Fresh install (no database): refused.
	token := "abababababababababababababababab"
	cfgPath := writeSCIMDiagnoseConfig(t, token)
	out, _ := captureStdout(t, func() error { return runAdminDiagnose(diagnoseCmd, nil) })
	require.Contains(t, out, "[FAIL] scim: ", "fresh install: refused; output:\n%s", out)

	cfg := loadDiagnoseTestConfig(t, cfgPath)
	seedUpgradedInstall(t, cfg, false)
	out, _ = captureStdout(t, func() error { return runAdminDiagnose(diagnoseCmd, nil) })
	require.Contains(t, out, "[WARN] scim: ", "upgraded install inside the grace period; output:\n%s", out)
	require.NotContains(t, out, "[FAIL] scim")
}
