// diagnose_transport_grace_test.go -- DIAGNOSE-BOOT-PARITY-1 item 2: the ADR-126
// 2.8 upgrade grace period. Where boot softens the cleartext refusal to a
// warning (an existing install, no adr126.cleartext_rule.enforced marker, a
// release below servercert.CleartextGraceEndsRelease), diagnose prints [WARN]
// with boot's warning text and exits 0; everywhere else it fails like boot.
//
// Not t.Parallel(): package convention (chdirTest, configPathFlag, os.Stdout).
package admin

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/servercert"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const cleartextOnNetworkHTTP = "    enabled: true\n    host: 0.0.0.0\n    port: \"8080\""

// seedUpgradedInstall gives cfg's database a schema and one user (an install
// that already ran), and the cleartext marker when withMarker is set.
func seedUpgradedInstall(t *testing.T, cfg *config.Config, withMarker bool) {
	t.Helper()
	db, err := storage.OpenGormDB(cfg)
	require.NoError(t, err)
	defer closeGormDB(db)
	require.NoError(t, db.AutoMigrate(&models.User{}, &models.SystemMetadata{}))
	require.NoError(t, db.Create(&models.User{Username: "admin", Email: "admin@example.test"}).Error)
	if withMarker {
		require.NoError(t, db.Create(&models.SystemMetadata{
			Key: config.ADR126CleartextEnforcedMarker, Value: "2026-11-01T00:00:00Z", UpdatedAt: time.Now(),
		}).Error)
	}
}

func setDiagnoseBuildVersion(t *testing.T, v string) {
	t.Helper()
	prev := diagnoseBuildVersion
	diagnoseBuildVersion = func() string { return v }
	t.Cleanup(func() { diagnoseBuildVersion = prev })
}

func TestDiagnoseTransport_UpgradeGrace(t *testing.T) {
	t.Run("upgraded install on a grace release: [WARN] with boot's text, exit 0", func(t *testing.T) {
		cfg := writeTransportDiagnoseConfig(t, cleartextOnNetworkHTTP, "")
		seedUpgradedInstall(t, cfg, false)
		setDiagnoseBuildVersion(t, "v0.98.0")
		want := servercert.JudgeCleartextRule(cfg, "v0.98.0", func() (bool, string) { return true, "this is an upgraded deployment (its database already has users)" })
		require.True(t, want.Softened, "premise: boot softens this")

		out, err := captureStdout(t, func() error { return diagnoseTransport(cfg) })
		require.NoError(t, err, "boot starts here, so diagnose must pass; output:\n%s", out)
		require.Contains(t, out, "[WARN] transport security: "+want.Warning)
		require.NotContains(t, out, "[FAIL]")
		require.NotContains(t, out, "[ OK ]")
	})

	t.Run("the marker ends the grace period: [FAIL]", func(t *testing.T) {
		cfg := writeTransportDiagnoseConfig(t, cleartextOnNetworkHTTP, "")
		seedUpgradedInstall(t, cfg, true)
		setDiagnoseBuildVersion(t, "v0.98.0")
		out, err := captureStdout(t, func() error { return diagnoseTransport(cfg) })
		require.Error(t, err)
		require.Contains(t, out, transportFailPrefix+servercert.CleartextRuleError(servercert.CleartextOnNetwork(cfg)).Error())
	})

	t.Run("release N+2 and builds without a release version refuse", func(t *testing.T) {
		for _, v := range []string{"v0.100.0", "v1.0.0", "dev", ""} {
			cfg := writeTransportDiagnoseConfig(t, cleartextOnNetworkHTTP, "")
			seedUpgradedInstall(t, cfg, false)
			setDiagnoseBuildVersion(t, v)
			out, err := captureStdout(t, func() error { return diagnoseTransport(cfg) })
			require.Error(t, err, "version %q; output:\n%s", v, out)
			require.Contains(t, out, "[INFO] transport security: the ADR-126 cleartext rule has no upgrade grace period here")
			require.Contains(t, out, transportFailPrefix)
		}
	})

	t.Run("a fresh install is refused", func(t *testing.T) {
		cfg := writeTransportDiagnoseConfig(t, cleartextOnNetworkHTTP, "") // no database file yet
		setDiagnoseBuildVersion(t, "v0.98.0")
		_, err := captureStdout(t, func() error { return diagnoseTransport(cfg) })
		require.Error(t, err)
		require.NoFileExists(t, cfg.Storage.Database.Path, "diagnose must not create the database to decide the grace period")
	})

	t.Run("loopback-only names are refused during the grace period too", func(t *testing.T) {
		cfg := writeTransportDiagnoseConfig(t,
			"    enabled: true\n    host: 0.0.0.0\n    port: \"8080\"\n    tls:\n      enabled: true\n      cert_file: server.crt\n      key_file: server.key",
			"  certificates:\n    source: private-ca\n    names:\n      - localhost\n")
		seedUpgradedInstall(t, cfg, false)
		setDiagnoseBuildVersion(t, "v0.98.0")
		out, err := captureStdout(t, func() error { return diagnoseTransport(cfg) })
		require.Error(t, err)
		require.Contains(t, out, transportFailPrefix+servercert.LoopbackNamesOnNetwork(cfg).Error())
	})
}
