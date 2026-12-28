// diagnose_encryption_at_rest_test.go -- REDTEAM D-6: diagnose fails where boot
// refuses encryption off without storage.encryption.insecure_disable_encryption_at_rest,
// and passes the same config once the opt-out is written.
//
// Not t.Parallel(): package convention (chdirTest, configPathFlag, os.Stdout).
package admin

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDiagnose_EncryptionOffNeedsTheOptOutLikeBoot(t *testing.T) {
	writeTransportDiagnoseConfig(t, loopbackHTTP, "")
	out, err := runDiagnoseForTest(t)
	require.NoError(t, err, "with the opt-out written, boot starts; output:\n%s", out)
	require.Contains(t, out, "[ OK ] encryption at rest")

	raw, err := os.ReadFile(configPathFlag)
	require.NoError(t, err)
	const optOut = "    insecure_disable_encryption_at_rest: true\n"
	require.Contains(t, string(raw), optOut, "premise: the fixture writes the opt-out")
	require.NoError(t, os.WriteFile(configPathFlag, []byte(strings.Replace(string(raw), optOut, "", 1)), 0o600))

	out, err = runDiagnoseForTest(t)
	require.Error(t, err, "diagnose must fail where boot refuses; output:\n%s", out)
	require.Contains(t, out, "[FAIL] encryption at rest: storage.encryption.enabled is false or not set")
	require.Contains(t, out, "storage.encryption.insecure_disable_encryption_at_rest: true")
	require.NotContains(t, out, "All startup checks", "must not claim a pass when a check failed")
}
