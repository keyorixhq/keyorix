package admin

import (
	"errors"
	"fmt"

	"github.com/keyorixhq/keyorix/internal/config"
)

// IdPProbeResult is what the identity-provider probe reports for one config.
type IdPProbeResult struct {
	// Trust has one line per identity provider (OIDC SSO provider or federation
	// issuer): which CA bundle its requests use (default, per entry, or system
	// roots only) and whether the TLS chain to it verified, with the reason
	// when not. No certificate content.
	Trust []string
	// Findings are failing providers (discovery, JWKS), named with the reason.
	// Warnings only: a down IdP must not fail a config check.
	Findings []string
	// Refusals are config errors the server refuses to start with (an
	// unreadable CA bundle, one with no certificate). They fail the check.
	Refusals []string
}

// idpProbe checks every configured identity provider the way the server does at
// start-up (CA bundles, discovery, the JWKS fetch). The OIDC code lives in
// package main, which cannot be imported from here, so main registers it with
// SetIdPProbe. Nil (not registered) means nothing is reported.
var idpProbe func(cfg *config.Config) IdPProbeResult

// SetIdPProbe registers the identity-provider probe used by `admin validate`
// and `admin validate --posture`.
func SetIdPProbe(f func(cfg *config.Config) IdPProbeResult) { idpProbe = f }

// idpProbeRun returns the probe result for cfg, or the zero result when no
// probe is registered or no identity provider is configured (no network then).
func idpProbeRun(cfg *config.Config) IdPProbeResult {
	if idpProbe == nil {
		return IdPProbeResult{}
	}
	sso := cfg.SSO.Enabled && len(cfg.SSO.Providers) > 0
	oidc := cfg.OIDC.Enabled && len(cfg.OIDC.Issuers) > 0
	if !sso && !oidc && cfg.IdentityProviders.CABundleFile == "" {
		return IdPProbeResult{}
	}
	return idpProbe(cfg)
}

// printSSOProbeFindings is the plain `admin validate` output: the trust line of
// every identity provider, then a warning block that never changes the exit
// code, then the refusals, which do.
func printSSOProbeFindings(cfg *config.Config) error {
	res := idpProbeRun(cfg)
	if len(res.Trust) > 0 {
		fmt.Println("\nIdentity providers (CA trust and TLS):")
		for _, l := range res.Trust {
			fmt.Println("   • " + l)
		}
	}
	if len(res.Findings) > 0 {
		fmt.Println("\nSSO providers (warning only, not counted toward the exit code):")
		for _, f := range res.Findings {
			fmt.Println("   ! " + f)
		}
	}
	if len(res.Refusals) == 0 {
		return nil
	}
	fmt.Println("\nIdentity providers:")
	for _, r := range res.Refusals {
		fmt.Println("   [FAIL] " + r)
	}
	return errors.New(res.Refusals[0])
}

// collectSSOProviderPosture adds the trust lines to --posture as information,
// the findings as warnings and the refusals as deviations.
func collectSSOProviderPosture(cfg *config.Config, report *postureReport) {
	res := idpProbeRun(cfg)
	for _, l := range res.Trust {
		report.info(l)
	}
	for _, f := range res.Findings {
		report.warn(f)
	}
	for _, r := range res.Refusals {
		report.deviate("identity providers", r)
	}
}
