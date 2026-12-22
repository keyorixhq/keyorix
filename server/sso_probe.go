package main

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/oidcverify"
	"github.com/keyorixhq/keyorix/server/admin"
)

// ssoPrivateCAHint is appended to a discovery or JWKS failure caused by an
// issuer certificate the server's OS trust store does not trust. Nothing here
// widens what is accepted: the fix is adding the CA to the trust store.
const ssoPrivateCAHint = "the issuer's certificate is signed by a CA that is not in the server's OS trust store; add that CA to the trust store (docs/operator/sso-private-ca.md)"

func init() { admin.SetSSOProbe(probeSSOProviders) }

// describeSSOFailure words an IdP fetch error for the operator, adding the
// trust-store hint when the cause is an unknown certificate authority.
func describeSSOFailure(err error) string {
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return fmt.Sprintf("%v: %s", err, ssoPrivateCAHint)
	}
	return err.Error()
}

// probeJWKS fetches the JWKS the discovery document advertises, over the same
// guarded client the IdP exchange uses, and checks it holds at least one key.
// It reports reachability and trust only; token verification still goes through
// core's own JWKS resolver.
func probeJWKS(jwksURI string) error {
	// The real resolver refuses a plaintext non-loopback jwks_uri, so a probe
	// that fetched it would report a provider as healthy that cannot log anyone in.
	if err := oidcverify.ValidateJWKSScheme(jwksURI); err != nil {
		return err
	}
	resp, err := ssoIdPHTTPClient().Get(jwksURI) // #nosec G107 -- jwks_uri host was matched to the operator-configured issuer by discoverOIDC
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks returned %s", resp.Status)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxDiscoveryBytes)).Decode(&set); err != nil {
		return fmt.Errorf("jwks is not a key set: %w", err)
	}
	if len(set.Keys) == 0 {
		return fmt.Errorf("jwks has no keys")
	}
	return nil
}

// probeSSOProviders is what `admin validate` runs: for each OIDC provider,
// discovery and then the JWKS fetch, one line per failure naming the provider
// and the reason. SAML providers need no network and are not probed.
func probeSSOProviders(sso config.SSOConfig) []string {
	var findings []string
	for _, pc := range sso.Providers {
		if pc.Name == "" || strings.EqualFold(pc.Type, "saml") {
			continue
		}
		if pc.Issuer == "" || pc.ClientID == "" || pc.RedirectURL == "" {
			findings = append(findings, fmt.Sprintf("SSO provider %q is misconfigured (issuer, client_id and redirect_url are required): it is skipped and /auth/sso/providers will not list it", pc.Name))
			continue
		}
		disc, err := discoverOIDC(pc.Issuer, pc.TokenEndpointHosts...)
		if err != nil {
			findings = append(findings, fmt.Sprintf("SSO provider %q discovery failed: %s: it is skipped and /auth/sso/providers will not list it", pc.Name, describeSSOFailure(err)))
			continue
		}
		if err := probeJWKS(disc.JWKSURI); err != nil {
			findings = append(findings, fmt.Sprintf("SSO provider %q jwks check failed: %s: logins through it will fail until the key set is reachable", pc.Name, describeSSOFailure(err)))
		}
	}
	return findings
}
