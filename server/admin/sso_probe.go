package admin

import (
	"fmt"

	"github.com/keyorixhq/keyorix/internal/config"
)

// ssoProbe checks every configured OIDC provider the way the server does at
// start-up (discovery, then the JWKS fetch) and returns one line per provider
// that fails, naming it and the reason. The OIDC code lives in package main,
// which cannot be imported from here, so main registers it with SetSSOProbe.
// Nil (not registered) means no SSO findings are reported.
var ssoProbe func(sso config.SSOConfig) []string

// SetSSOProbe registers the OIDC reachability probe used by `admin validate`
// and `admin validate --posture`.
func SetSSOProbe(f func(sso config.SSOConfig) []string) { ssoProbe = f }

// ssoProbeFindings returns the failing-provider lines for cfg, or nil when SSO
// is off, has no providers, or no probe is registered.
func ssoProbeFindings(cfg *config.Config) []string {
	if ssoProbe == nil || !cfg.SSO.Enabled || len(cfg.SSO.Providers) == 0 {
		return nil
	}
	return ssoProbe(cfg.SSO)
}

// printSSOProbeFindings is the plain `admin validate` output: a warning block
// that never changes the exit code (a down IdP must not fail a config check).
func printSSOProbeFindings(cfg *config.Config) {
	findings := ssoProbeFindings(cfg)
	if len(findings) == 0 {
		return
	}
	fmt.Println("\nSSO providers (warning only, not counted toward the exit code):")
	for _, f := range findings {
		fmt.Println("   ! " + f)
	}
}

// collectSSOProviderPosture adds the same findings to --posture as warnings.
func collectSSOProviderPosture(cfg *config.Config, report *postureReport) {
	for _, f := range ssoProbeFindings(cfg) {
		report.warn(f)
	}
}
