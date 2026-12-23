package admin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

func withSSOProbe(t *testing.T, f func(config.SSOConfig) []string) {
	t.Helper()
	prev := ssoProbe
	SetSSOProbe(f)
	t.Cleanup(func() { ssoProbe = prev })
}

func ssoEnabledConfig() *config.Config {
	cfg := &config.Config{}
	cfg.SSO.Enabled = true
	cfg.SSO.Providers = []config.SSOProviderConfig{{Name: "corp"}}
	return cfg
}

// A failing provider shows up in --posture as a warning (never a deviation) and
// in plain `admin validate` output.
func TestSSOProbe_FailureIsAWarningInPostureAndValidate(t *testing.T) {
	withSSOProbe(t, func(config.SSOConfig) []string {
		return []string{`SSO provider "corp" discovery failed: x509: certificate signed by unknown authority`}
	})
	report := &postureReport{}
	collectSSOProviderPosture(ssoEnabledConfig(), report)
	require.Len(t, report.warnings, 1)
	assert.Contains(t, report.warnings[0], `SSO provider "corp"`)
	assert.Empty(t, report.deviations)

	out, err := captureStdout(t, func() error { printSSOProbeFindings(ssoEnabledConfig()); return nil })
	require.NoError(t, err)
	assert.Contains(t, out, `SSO provider "corp" discovery failed`)
	assert.Contains(t, out, "not counted toward the exit code")
}

func TestSSOProbe_QuietWhenOffEmptyOrUnregistered(t *testing.T) {
	called := false
	withSSOProbe(t, func(config.SSOConfig) []string { called = true; return []string{"x"} })

	off := ssoEnabledConfig()
	off.SSO.Enabled = false
	none := ssoEnabledConfig()
	none.SSO.Providers = nil
	for _, cfg := range []*config.Config{off, none} {
		report := &postureReport{}
		collectSSOProviderPosture(cfg, report)
		assert.Empty(t, report.warnings)
	}
	assert.False(t, called, "the probe must not run (no network) when SSO is off or has no providers")

	SetSSOProbe(nil)
	report := &postureReport{}
	collectSSOProviderPosture(ssoEnabledConfig(), report)
	assert.Empty(t, report.warnings)
}
