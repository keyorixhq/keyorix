// diagnose_startup_validation_test.go -- PR #5176 review: boot's
// runStartupValidation (internal/startup.ValidateStartup) also requires 0600 on
// the database file, the config file and the TLS files, which the "key file
// security" line does not cover. diagnose runs the same validation read-only,
// in boot's order, so it reports a 0644 database exactly when boot refuses it.
//
// Not t.Parallel(): package convention (chdirTest, configPathFlag, os.Stdout).
package admin

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/startup"
)

const loopbackHTTP = "    enabled: true\n    host: 127.0.0.1\n    port: \"8080\""

func fileModeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	return info.Mode().Perm()
}

// Both ADR-112 keys written in the config: boot does not read the database
// before its startup validation, so a 0644 database is refused (the review's
// probe). diagnose must fail with boot's text and leave the mode for the
// operator to fix.
func TestDiagnose_RefusesWorldReadableDatabase(t *testing.T) {
	cfg := writeTransportDiagnoseConfig(t, loopbackHTTP, "security:\n  enable_file_permission_check: true\n  require_mfa: true\n")
	seedUpgradedInstall(t, cfg, false)
	require.NoError(t, os.Chmod(cfg.Storage.Database.Path, 0o644))

	_, want := startup.ValidateStartup(configPathFlag, false)
	require.Error(t, want, "premise: boot's startup validation refuses a 0644 database")
	require.Equal(t, os.FileMode(0o644), fileModeOf(t, cfg.Storage.Database.Path), "premise: the validation does not fix it")

	out, err := runDiagnoseForTest(t)
	require.Error(t, err, "diagnose must fail where boot refuses; output:\n%s", out)
	require.Contains(t, out, "[FAIL] startup validation: "+want.Error())
	require.Contains(t, err.Error(), "startup validation")
	require.Contains(t, out, "would refuse to start on its startup validation")
	require.NotContains(t, out, "All startup checks", "must not claim a pass when a check failed")
}

// require_mfa left at its default: boot reads the database to decide its grace
// period before the startup validation, which tightens a local database to
// 0600, so boot validates the tightened file and starts. diagnose follows the
// same order: [ OK ], and the file ends at 0600 as after a boot.
func TestDiagnose_DatabaseTightenedBeforeValidationLikeBoot(t *testing.T) {
	cfg := writeTransportDiagnoseConfig(t, loopbackHTTP, "security:\n  enable_file_permission_check: true\n")
	seedUpgradedInstall(t, cfg, false)
	require.NoError(t, os.Chmod(cfg.Storage.Database.Path, 0o644))

	out, err := runDiagnoseForTest(t)
	require.NoError(t, err, "boot starts here; output:\n%s", out)
	require.Contains(t, out, "[ OK ] startup validation")
	require.Equal(t, os.FileMode(0o600), fileModeOf(t, cfg.Storage.Database.Path))
}

// Under the ADR-112 file-permission grace (key left at its default, an upgraded
// database without the enforcement marker) boot logs the failure and starts:
// diagnose prints [WARN] for it.
func TestDiagnose_StartupValidationUpgradeGraceWarns(t *testing.T) {
	t.Setenv("KEYORIX_MASTER_PASSWORD", keyLockTestPassphrase)
	dir := t.TempDir()
	cfgPath := writeDiagnoseConfig(t, dir, "    enabled: true\n    dek_path: dek.key\n    salt_path: kek.salt", "")
	chdirTest(t, dir)
	require.NoError(t, os.WriteFile("dek.key", make([]byte, 60), 0o600))
	require.NoError(t, os.WriteFile("kek.salt", make([]byte, 32), 0o600))
	require.NoError(t, os.Chmod("dek.key", 0o644))
	cfg, err := config.Load(cfgPath)
	require.NoError(t, err)
	seedUpgradedInstall(t, cfg, false)

	out, _ := runDiagnoseForTest(t)
	require.Contains(t, out, "[WARN] startup validation: file permission validation failed")
	require.NotContains(t, out, "[FAIL] startup validation")
}

func TestDiagnose_StartupValidationOKWhenBootPasses(t *testing.T) {
	cfg := writeTransportDiagnoseConfig(t, loopbackHTTP, "security:\n  enable_file_permission_check: true\n  require_mfa: true\n")
	seedUpgradedInstall(t, cfg, false)

	out, err := runDiagnoseForTest(t)
	require.NoError(t, err, "output:\n%s", out)
	require.Contains(t, out, "[ OK ] startup validation")
}
