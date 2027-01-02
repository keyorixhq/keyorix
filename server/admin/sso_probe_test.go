package admin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

func withIdPProbe(t *testing.T, f func(*config.Config) IdPProbeResult) {
	t.Helper()
	prev := idpProbe
	SetIdPProbe(f)
	t.Cleanup(func() { idpProbe = prev })
}

func ssoEnabledConfig() *config.Config {
	cfg := &config.Config{}
	cfg.SSO.Enabled = true
	cfg.SSO.Providers = []config.SSOProviderConfig{{Name: "corp"}}
	return cfg
}

// A failing provider shows up in --posture as a warning (never a deviation) and
// in plain `admin validate` output; the trust line is information in both.
func TestSSOProbe_FailureIsAWarningInPostureAndValidate(t *testing.T) {
	withIdPProbe(t, func(*config.Config) IdPProbeResult {
		return IdPProbeResult{
			Trust:    []string{`SSO provider "corp": trust: system roots only; TLS to idp.example: chain NOT verified: certificate signed by an unknown authority`},
			Findings: []string{`SSO provider "corp" discovery failed: x509: certificate signed by unknown authority`},
		}
	})
	report := &postureReport{}
	collectSSOProviderPosture(ssoEnabledConfig(), report)
	require.Len(t, report.warnings, 1)
	assert.Contains(t, report.warnings[0], `SSO provider "corp"`)
	assert.Empty(t, report.deviations)
	require.Len(t, report.informational, 1)
	assert.Contains(t, report.informational[0], "trust: system roots only")

	out, err := captureStdout(t, func() error { return printSSOProbeFindings(ssoEnabledConfig()) })
	require.NoError(t, err)
	assert.Contains(t, out, `SSO provider "corp" discovery failed`)
	assert.Contains(t, out, "not counted toward the exit code")
	assert.Contains(t, out, "Identity providers (CA trust and TLS):")
	assert.Contains(t, out, "chain NOT verified")
}

// A CA bundle the server would refuse to start with fails `admin validate` and
// is a deviation in --posture, not a warning.
func TestIdPProbe_RefusalFailsValidateAndDeviatesPosture(t *testing.T) {
	const refusal = `identity-provider CA bundle: identity_providers.ca_bundle_file (/etc/keyorix/ca.pem) holds no certificate: the server refuses to start with this config`
	withIdPProbe(t, func(*config.Config) IdPProbeResult { return IdPProbeResult{Refusals: []string{refusal}} })

	report := &postureReport{}
	collectSSOProviderPosture(ssoEnabledConfig(), report)
	require.Len(t, report.deviations, 1)
	assert.Contains(t, report.deviations[0].detail, "holds no certificate")
	assert.Empty(t, report.warnings)

	out, err := captureStdout(t, func() error { return printSSOProbeFindings(ssoEnabledConfig()) })
	require.Error(t, err)
	assert.Contains(t, out, "[FAIL] "+refusal)
}

func TestSSOProbe_QuietWhenOffEmptyOrUnregistered(t *testing.T) {
	called := false
	withIdPProbe(t, func(*config.Config) IdPProbeResult {
		called = true
		return IdPProbeResult{Findings: []string{"x"}}
	})

	off := ssoEnabledConfig()
	off.SSO.Enabled = false
	none := ssoEnabledConfig()
	none.SSO.Providers = nil
	for _, cfg := range []*config.Config{off, none} {
		report := &postureReport{}
		collectSSOProviderPosture(cfg, report)
		assert.Empty(t, report.warnings)
	}
	assert.False(t, called, "the probe must not run (no network) when no identity provider or CA bundle is configured")

	// A federation issuer, or the shared bundle alone, does run it.
	fed := &config.Config{}
	fed.OIDC.Enabled = true
	fed.OIDC.Issuers = []config.OIDCIssuerConfig{{Name: "k8s"}}
	bundleOnly := &config.Config{}
	bundleOnly.IdentityProviders.CABundleFile = "/etc/keyorix/ca.pem"
	for _, cfg := range []*config.Config{fed, bundleOnly} {
		called = false
		collectSSOProviderPosture(cfg, &postureReport{})
		assert.True(t, called)
	}

	SetIdPProbe(nil)
	report := &postureReport{}
	collectSSOProviderPosture(ssoEnabledConfig(), report)
	assert.Empty(t, report.warnings)
}
