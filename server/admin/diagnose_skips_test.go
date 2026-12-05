// diagnose_skips_test.go -- DIAGNOSE-BOOT-PARITY-1 item 3: a boot refusal that
// diagnose cannot run read-only is printed as an explicit
// "[SKIP] <name> (not checked by diagnose: <why>)" line, never silence.
//
// Not t.Parallel(): package convention (chdirTest, configPathFlag, os.Stdout).
package admin

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDiagnose_SaysWhichBootStepsItDoesNotCheck(t *testing.T) {
	writeTransportDiagnoseConfig(t, "    enabled: true\n    host: 127.0.0.1\n    port: \"8080\"", "")
	out, err := runDiagnoseForTest(t)
	require.NoError(t, err, "output:\n%s", out)

	skipped := 0
	for key, c := range BootCoverage {
		if c.Skip == "" {
			continue
		}
		skipped++
		name := key
		if c.Group != "" {
			name = c.Group
		}
		require.Contains(t, out, "[SKIP] "+name+" (not checked by diagnose: "+c.Skip+")", "step %s", key)
	}
	require.Greater(t, skipped, 10, "the registry lists the skipped steps")
	require.Equal(t, 1, strings.Count(out, "[SKIP] "+coreWiringGroup), "the core wiring steps are one line, not one per step")
	require.Contains(t, out, "[SKIP] initializeCoreService (not checked by diagnose:")
	require.Contains(t, out, "All startup checks that can fail this server's boot passed.")
}

func TestDiagnose_RunsTheConfigOnlyBootChecksAndSaysSo(t *testing.T) {
	writeTransportDiagnoseConfig(t, "    enabled: true\n    host: 127.0.0.1\n    port: \"8080\"", "")
	out, _ := runDiagnoseForTest(t)
	for _, line := range []string{
		"[ OK ] relative key path base", "[ OK ] FIPS self-test", "[ OK ] i18n", "[ OK ] key file security",
		"[ OK ] secret file security", "[ OK ] scim", "[ OK ] key file consistency", "[ OK ] transport security",
	} {
		require.Contains(t, out, line)
	}
}

// Every Check an entry names is a line diagnose prints (a label that no line
// carries would be a claim with no mechanism).
func TestDiagnose_EveryCoverageCheckIsALine(t *testing.T) {
	writeTransportDiagnoseConfig(t, "    enabled: true\n    host: 127.0.0.1\n    port: \"8080\"", "")
	out, _ := runDiagnoseForTest(t)
	for key, c := range BootCoverage {
		if c.Check == "" {
			continue
		}
		require.Regexp(t, `\[(?: OK |FAIL|WARN|INFO|SKIP)\] `+regexpQuote(c.Check)+`\b`, out, "boot step %s names diagnose line %q", key, c.Check)
	}
}

func regexpQuote(s string) string {
	return strings.NewReplacer(`/`, `\/`, `.`, `\.`, `(`, `\(`, `)`, `\)`).Replace(s)
}
