// diagnose_startup_validation_test.go -- PR #5176 review: boot's
// runStartupValidation (internal/startup.ValidateStartup) also requires 0600 on
// the database file, the config file and the TLS files, which the "key file
// security" line does not cover. diagnose runs the same validation read-only,
// so a 0644 database is a [FAIL], not "All startup checks ... passed".
//
// Not t.Parallel(): package convention (chdirTest, configPathFlag, os.Stdout).
package admin

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/startup"
)

const loopbackHTTP = "    enabled: true\n    host: 127.0.0.1\n    port: \"8080\""

func TestDiagnose_RefusesWorldReadableDatabase(t *testing.T) {
	cfg := writeTransportDiagnoseConfig(t, loopbackHTTP, "security:\n  enable_file_permission_check: true\n")
	seedUpgradedInstall(t, cfg, false)
	require.NoError(t, os.Chmod(cfg.Storage.Database.Path, 0o644))

	_, want := startup.ValidateStartup(configPathFlag, false)
	require.Error(t, want, "premise: boot's startup validation refuses a 0644 database")
	require.NoError(t, os.Chmod(cfg.Storage.Database.Path, 0o644)) // in case a later change lets the premise fix it

	out, err := runDiagnoseForTest(t)
	require.Error(t, err, "diagnose must fail where boot refuses; output:\n%s", out)
	require.Contains(t, out, "[FAIL] startup validation: "+want.Error())
	require.Contains(t, err.Error(), "startup validation")
	require.NotContains(t, out, "All startup checks", "must not claim a pass when a check failed")
}

// Under the ADR-112 file-permission grace (key left at its default, an upgraded
// database without the enforcement marker) boot logs the failure and starts:
// diagnose prints [WARN] and exits 0. The database is still 0644 when the
// validation reads it, so this also fails if a database open (which tightens
// the mode) moves in front of the check.
func TestDiagnose_StartupValidationUpgradeGraceWarns(t *testing.T) {
	cfg := writeTransportDiagnoseConfig(t, loopbackHTTP, "")
	seedUpgradedInstall(t, cfg, false)
	require.NoError(t, os.Chmod(cfg.Storage.Database.Path, 0o644))

	out, err := runDiagnoseForTest(t)
	require.NoError(t, err, "boot starts under the grace period; output:\n%s", out)
	require.Contains(t, out, "[WARN] startup validation")
	require.NotContains(t, out, "[FAIL]")
}

func TestDiagnose_StartupValidationOKWhenBootPasses(t *testing.T) {
	cfg := writeTransportDiagnoseConfig(t, loopbackHTTP, "security:\n  enable_file_permission_check: true\n")
	seedUpgradedInstall(t, cfg, false)

	out, err := runDiagnoseForTest(t)
	require.NoError(t, err, "output:\n%s", out)
	require.Contains(t, out, "[ OK ] startup validation")
}
