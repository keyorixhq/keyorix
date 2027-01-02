package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/oidcverify"
	"github.com/keyorixhq/keyorix/server/admin"
)

// ssoPrivateCAHint is appended to a discovery or JWKS failure caused by an
// issuer certificate neither the server's OS trust store nor the entry's CA
// bundle trusts. Nothing here widens what is accepted: the fix is configuring
// the CA.
const ssoPrivateCAHint = "the issuer's certificate is signed by a CA that is not in the server's OS trust store or in the CA bundle configured for it; put that CA in identity_providers.ca_bundle_file (or the entry's own ca_bundle_file) or in the trust store (docs/operator/sso-private-ca.md)"

func init() { admin.SetIdPProbe(probeIdentityProviders) }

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
	return probeJWKSWith(ssoIdPHTTPClient(), jwksURI)
}

// probeJWKSWith is probeJWKS over the provider's own client.
func probeJWKSWith(client *http.Client, jwksURI string) error {
	// The real resolver refuses a plaintext non-loopback jwks_uri, so a probe
	// that fetched it would report a provider as healthy that cannot log anyone in.
	if err := oidcverify.ValidateJWKSScheme(jwksURI); err != nil {
		return err
	}
	resp, err := client.Get(jwksURI) // #nosec G107 -- jwks_uri host was matched to the operator-configured issuer by discoverOIDC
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

// probeSSOProviders is the SSO findings of probeIdentityProviders for an
// otherwise empty config (no shared CA bundle, no federation issuers).
func probeSSOProviders(sso config.SSOConfig) []string {
	return probeIdentityProviders(&config.Config{SSO: sso}).Findings
}

// probeIdentityProviders is what `admin validate` and `--posture` run. It reads
// the CA bundles exactly as boot does (loadIdPTrust); a bundle boot would refuse
// is a Refusal and nothing is contacted. Otherwise, for each identity provider
// it prints one Trust line: which bundle its requests use (default, per entry,
// or system roots only) and whether the TLS chain to it verified, with the
// reason when not. For each OIDC SSO provider it then runs discovery and the
// JWKS fetch over that provider's own client, and for each federation issuer
// the JWKS fetch over the resolver's client for that issuer; every failure is a
// Finding (a warning: a down IdP must not fail a config check). SAML providers
// need no network and are not probed. No certificate content is printed.
func probeIdentityProviders(cfg *config.Config) admin.IdPProbeResult { // NOSONAR -- cognitive complexity, suppress go:S3776
	var res admin.IdPProbeResult
	trust, err := loadIdPTrust(cfg)
	if err != nil {
		res.Refusals = append(res.Refusals, fmt.Sprintf("identity-provider CA bundle: %v: the server refuses to start with this config", err))
		return res
	}
	if cfg.SSO.Enabled {
		for _, pc := range cfg.SSO.Providers {
			if pc.Name == "" || strings.EqualFold(pc.Type, "saml") {
				continue
			}
			if pc.Issuer == "" || pc.ClientID == "" || pc.RedirectURL == "" {
				res.Findings = append(res.Findings, fmt.Sprintf("SSO provider %q is misconfigured (issuer, client_id and redirect_url are required): it is skipped and /auth/sso/providers will not list it", pc.Name))
				continue
			}
			t := trust.providers[pc.Name]
			client := ssoIdPHTTPClientWithRoots(t.roots)
			disc, err := discoverOIDCWith(client, pc.Issuer, pc.TokenEndpointHosts...)
			res.Trust = append(res.Trust, idpTrustLine("SSO provider", pc.Name, pc.Issuer, t, err))
			if err != nil {
				res.Findings = append(res.Findings, fmt.Sprintf("SSO provider %q discovery failed: %s: it is skipped and /auth/sso/providers will not list it", pc.Name, describeSSOFailure(err)))
				continue
			}
			if err := probeJWKSWith(client, disc.JWKSURI); err != nil {
				res.Findings = append(res.Findings, fmt.Sprintf("SSO provider %q jwks check failed: %s: logins through it will fail until the key set is reachable", pc.Name, describeSSOFailure(err)))
			}
		}
	}
	if cfg.OIDC.Enabled && len(cfg.OIDC.Issuers) > 0 {
		jwksURIs := map[string]string{}
		for _, iss := range cfg.OIDC.Issuers {
			jwksURIs[iss.Issuer] = iss.JWKSURI
		}
		resolver, err := oidcverify.NewHTTPJWKSResolverWithRoots(jwksURIs, issuerRoots(trust.issuers, jwksURIs))
		if err != nil {
			res.Refusals = append(res.Refusals, fmt.Sprintf("OIDC federation: %v: the server refuses to start with this config", err))
			return res
		}
		for _, iss := range cfg.OIDC.Issuers {
			perr := resolver.Probe(context.Background(), iss.Issuer)
			res.Trust = append(res.Trust, idpTrustLine("OIDC issuer", iss.Name, iss.JWKSURI, trust.issuers[iss.Issuer], perr))
			if perr != nil {
				res.Findings = append(res.Findings, fmt.Sprintf("OIDC issuer %q jwks fetch failed: %s: federated tokens from it will be refused until the key set is reachable", iss.Name, describeSSOFailure(perr)))
			}
		}
	}
	return res
}

// idpTrustLine is one provider's trust line: kind, name, the host contacted,
// the bundle used and the TLS verdict for err (the result of the first request).
func idpTrustLine(kind, name, rawURL string, t idpTrust, err error) string {
	u, perr := url.Parse(rawURL)
	if perr != nil || u.Host == "" {
		return fmt.Sprintf("%s %q: trust: %s; TLS: not checked (the URL is invalid)", kind, name, t.describe())
	}
	if u.Scheme == "http" {
		return fmt.Sprintf("%s %q: trust: %s; TLS to %s: not used (plain http, loopback only)", kind, name, t.describe(), u.Host)
	}
	return fmt.Sprintf("%s %q: trust: %s; TLS to %s: %s", kind, name, t.describe(), u.Host, tlsVerdict(err))
}

// tlsVerdict says whether the TLS chain verified, from the error of a request
// over https. A certificate error means it did not. Any other transport error
// (*url.Error: dial, timeout, a handshake that failed for another reason) means
// the chain was never judged. An error that is not a transport error (an HTTP
// status or a bad document) arrived with a response, so the chain verified. The
// reasons are fixed words, never certificate content.
func tlsVerdict(err error) string {
	if err == nil {
		return "chain verified"
	}
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return "chain NOT verified: certificate signed by an unknown authority (the CA is not in the bundle or the system roots)"
	}
	if _, ok := errors.AsType[x509.HostnameError](err); ok {
		return "chain NOT verified: the certificate is not valid for this host name"
	}
	if ce, ok := errors.AsType[x509.CertificateInvalidError](err); ok {
		return fmt.Sprintf("chain NOT verified: the certificate is invalid (x509 reason %d)", ce.Reason)
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return "chain NOT verified: the certificate does not chain to the bundle or the system roots"
	}
	if ue, ok := errors.AsType[*url.Error](err); ok {
		if ue.Timeout() {
			return "not checked: the connection timed out"
		}
		return "not checked: the provider could not be reached or the TLS handshake failed before the chain was judged"
	}
	return "chain verified"
}
