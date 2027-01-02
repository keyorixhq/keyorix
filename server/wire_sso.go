package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/netutil"
	samlpkg "github.com/keyorixhq/keyorix/internal/saml"
	"github.com/keyorixhq/keyorix/internal/secretenv"
	"golang.org/x/oauth2"
)

// oidcDiscovery is the subset of an OIDC discovery document we need.
type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// maxDiscoveryBytes caps the discovery document we read into memory.
const maxDiscoveryBytes = 1 << 20 // 1 MiB

// oidcDiscoveryTransport guards the SSO OIDC-discovery fetch the same way
// jwksEgressTransport guards the JWKS fetch (F2, adversarial-review 2026-09-14):
// clone http.DefaultTransport (preserving proxy-from-environment and pooling, the
// prior behaviour) and re-validate every direct-dial target against
// netutil.IsLinkLocal, so a misconfigured or compromised issuer whose
// /.well-known/openid-configuration resolves to the cloud instance-metadata
// endpoint (169.254.169.254) can never be dialed. Link-local-only by design:
// RFC-1918/on-prem and loopback issuers stay reachable (requireSecureOrLoopback
// already permits http on loopback for dev), which is keyorix's primary
// deployment shape. When an egress proxy is configured the dial targets the proxy
// rather than the issuer — accepted, same as the JWKS client.
var oidcDiscoveryTransport = func() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = (&netutil.Dialer{Disallow: netutil.IsLinkLocal}).DialContext
	return tr
}()

// ssoIdPHTTPClient is the one client for every server-side request to an OIDC
// identity provider: the discovery GET and the authorization-code exchange
// (#4738). Both get oidcDiscoveryTransport's link-local dial guard and the
// same host:port, never https->http, bounded redirect policy. Before #4738 the exchange
// carried no client in its context, so x/oauth2 used http.DefaultClient: no dial
// guard, and up to 10 redirects followed, including a 307 that resends the POST
// (code, PKCE verifier, client credentials) to another origin.
func ssoIdPHTTPClient() *http.Client {
	return ssoIdPHTTPClientWithRoots(nil)
}

// ssoIdPHTTPClientWithRoots is ssoIdPHTTPClient for one provider with an
// operator CA bundle (ADR-075 Decision 1): roots is the system roots plus that
// bundle, set on a clone of oidcDiscoveryTransport (same dial guard, proxy and
// pooling). nil keeps the shared transport and the system roots. The client is
// built once per provider at start-up and used for that provider only.
func ssoIdPHTTPClientWithRoots(roots *x509.CertPool) *http.Client {
	tr := oidcDiscoveryTransport
	if roots != nil {
		tr = oidcDiscoveryTransport.Clone()
		tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{
		Timeout:       10 * time.Second,
		Transport:     tr,
		CheckRedirect: noDiscoveryCrossOriginRedirect,
	}
}

// discoverOIDC fetches an issuer's /.well-known/openid-configuration and validates
// it. The issuer must use https (http only for loopback) so the document — which
// names the jwks_uri that ultimately supplies the token-signing keys — is not
// fetched over plaintext where a MITM could redirect key fetching to attacker keys.
// Per the OIDC spec the document's own issuer must equal the configured issuer, and
// the jwks_uri it advertises must live on the issuer's host, so a tampered/hostile
// discovery doc can't point key fetching at an unrelated host. The token_endpoint
// (which receives the client credentials and the code) must pass
// validateTokenEndpoint; tokenEndpointHosts are the extra hosts the operator
// listed for it (sso.providers[].token_endpoint_hosts).
func discoverOIDC(issuer string, tokenEndpointHosts ...string) (*oidcDiscovery, error) {
	return discoverOIDCWith(ssoIdPHTTPClient(), issuer, tokenEndpointHosts...)
}

// discoverOIDCWith is discoverOIDC over the provider's own client.
func discoverOIDCWith(client *http.Client, issuer string, tokenEndpointHosts ...string) (*oidcDiscovery, error) {
	iss, err := url.Parse(strings.TrimRight(issuer, "/"))
	if err != nil || iss.Host == "" {
		return nil, fmt.Errorf("invalid issuer %q", issuer)
	}
	if err := requireSecureOrLoopback(iss, "issuer"); err != nil {
		return nil, err
	}

	u := strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
	resp, err := client.Get(u) // #nosec G107 -- issuer is operator-configured and https-validated above
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discovery returned %s", resp.Status)
	}
	var d oidcDiscovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxDiscoveryBytes)).Decode(&d); err != nil {
		return nil, err
	}
	if d.AuthorizationEndpoint == "" || d.TokenEndpoint == "" || d.JWKSURI == "" {
		return nil, fmt.Errorf("discovery document is missing required endpoints")
	}
	// OIDC Discovery 4.3: the issuer is required and must match exactly. A document
	// that omits it is refused, not waved through. Neither value is echoed: the
	// configured issuer is operator input and the document's is attacker-controlled.
	if strings.TrimSpace(d.Issuer) == "" {
		return nil, fmt.Errorf("discovery document has no issuer (required by OIDC Discovery 4.3)")
	}
	if strings.TrimRight(d.Issuer, "/") != strings.TrimRight(issuer, "/") {
		return nil, fmt.Errorf("discovery document issuer does not match the configured sso issuer")
	}
	jwksURL, err := url.Parse(d.JWKSURI)
	if err != nil || jwksURL.Host == "" {
		return nil, fmt.Errorf("discovery jwks_uri %q is invalid", d.JWKSURI)
	}
	if !strings.EqualFold(jwksURL.Hostname(), iss.Hostname()) {
		return nil, fmt.Errorf("discovery jwks_uri host %q does not match issuer host %q", jwksURL.Hostname(), iss.Hostname())
	}
	if err := validateTokenEndpoint(d.TokenEndpoint, iss, tokenEndpointHosts); err != nil {
		return nil, err
	}
	return &d, nil
}

// validateTokenEndpoint is the discovery-time rule for the token_endpoint (#4738).
// Its host must be the issuer's host or one the operator listed, compared like the
// jwks_uri host (net/url hostname, case-insensitive, port ignored). Its scheme
// must be https; http is accepted only when the issuer itself is http (which
// requireSecureOrLoopback limits to loopback) and the endpoint is loopback too, so
// an https issuer can never hand the credentials to a plaintext endpoint. The
// authorization_endpoint is deliberately not checked here: the server never dials
// it, it only redirects the browser there.
func validateTokenEndpoint(raw string, iss *url.URL, extraHosts []string) error {
	tok, err := url.Parse(raw)
	if err != nil || tok.Hostname() == "" {
		return fmt.Errorf("discovery token_endpoint is invalid")
	}
	switch {
	case tok.Scheme == "https":
	case tok.Scheme == "http" && iss.Scheme == "http" && netutil.IsLoopbackHost(tok.Hostname()):
	default:
		return fmt.Errorf("discovery token_endpoint on host %q must use https (http only for a loopback issuer)", tok.Hostname())
	}
	host := tok.Hostname()
	if strings.EqualFold(host, iss.Hostname()) {
		return nil
	}
	for _, h := range extraHosts {
		if strings.TrimSpace(h) == "" {
			continue
		}
		if strings.EqualFold(host, strings.TrimSpace(h)) {
			return nil
		}
	}
	return fmt.Errorf("discovery token_endpoint host %q is neither the issuer host %q nor listed in token_endpoint_hosts", host, iss.Hostname())
}

// requireSecureOrLoopback rejects a non-https URL unless its host is loopback.
func requireSecureOrLoopback(u *url.URL, label string) error {
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && netutil.IsLoopbackHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("%s %q must use https (http is allowed only for localhost)", label, u.Redacted())
}

// noDiscoveryCrossOriginRedirect rejects a discovery redirect that changes host or
// downgrades the scheme, so a redirect can't pull the document from an unexpected host.
func noDiscoveryCrossOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return nil
	}
	if len(via) >= maxDiscoveryRedirects {
		return fmt.Errorf("sso idp: refusing redirect after %d hops", len(via))
	}
	prev := via[len(via)-1].URL
	if !strings.EqualFold(req.URL.Host, prev.Host) {
		return fmt.Errorf("sso idp: refusing cross-host redirect to %q", req.URL.Host)
	}
	if prev.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("sso idp: refusing scheme downgrade to %q", req.URL.Scheme)
	}
	return nil
}

// wireHumanSSO wires human SSO login (OIDC authorization-code flow, and SAML)
// when configured. Each provider's endpoints are discovered from its issuer; a
// provider whose discovery fails (or, for SAML, is misconfigured) is skipped
// with a warning rather than failing startup. An unreadable CA bundle is the
// exception: it returns an error and stops boot.
func wireHumanSSO(cfg *config.Config, coreService *core.KeyorixCore) error {
	sso := cfg.SSO
	wireSCIMOffboarding(sso, coreService)
	if !sso.Enabled || len(sso.Providers) == 0 {
		return nil
	}
	// A bad CA bundle is structural config, not a network condition: it stops
	// boot (ADR-075 Decision 1) instead of skipping the provider.
	trust, err := loadIdPTrust(cfg)
	if err != nil {
		return fmt.Errorf("identity-provider CA bundle: %w", err)
	}
	providers, jwks, n := buildSSOProvidersWithTrust(sso, trust.providers)
	if n > 0 {
		coreService.SetSSOProviders(providers, jwks)
		log.Printf("Human SSO enabled for %d provider(s)", n)
	}
	logUnusableSSOProviders(n, len(sso.Providers))
	return nil
}

// logUnusableSSOProviders says, once, that some configured providers were
// skipped, so an empty GET /auth/sso/providers is not silent.
func logUnusableSSOProviders(usable, configured int) {
	if usable >= configured {
		return
	}
	log.Printf("WARNING: SSO is enabled but only %d of %d configured provider(s) are usable (reasons are logged above); GET /auth/sso/providers lists only the usable ones and returns [] when there are none", usable, configured)
}

// wireSCIMOffboarding hands core the providers with scim_offboarding on. It runs before
// the sso.enabled check and does not depend on discovery: the sso: accounts exist
// whether or not the provider can sign anyone in today, and offboarding them is a
// revocation.
func wireSCIMOffboarding(sso config.SSOConfig, coreService *core.KeyorixCore) {
	names := scimOffboardingNames(sso)
	coreService.SetSCIMOffboardingProviders(names)
	if len(names) > 0 {
		log.Printf("SCIM may deactivate and delete sso: accounts of provider(s): %s (sso.providers[].scim_offboarding)", strings.Join(names, ", "))
	}
}

// scimOffboardingNames returns the providers with scim_offboarding on, minus any whose
// name could match another provider's accounts (logged and left off).
func scimOffboardingNames(sso config.SSOConfig) []string {
	var names []string
	for _, p := range sso.Providers {
		if !p.SCIMOffboarding {
			continue
		}
		if p.Name == "" || strings.Contains(p.Name, ":") || ssoNameShadowed(sso, p.Name) {
			log.Printf("SECURITY: sso provider %q sets scim_offboarding but its name is empty, contains ':' or is the prefix of another provider's name followed by ':'; SCIM offboarding stays off for it", p.Name)
			continue
		}
		names = append(names, p.Name)
	}
	return names
}

// ssoNameShadowed reports whether another provider's name starts with name+":", so its
// accounts' "sso:<other>:<sub>" would also carry the "sso:<name>:" prefix.
func ssoNameShadowed(sso config.SSOConfig, name string) bool {
	for _, q := range sso.Providers {
		if strings.HasPrefix(q.Name, name+":") {
			return true
		}
	}
	return false
}

// ssoCompleteURL derives the SPA completion URL (<redirect origin>/sso/complete, off
// /auth/ so the SPA serves it; the completion values ride in the fragment)
// from a provider's redirect_url.
func ssoCompleteURL(redirectURL string) (string, error) {
	u, err := url.Parse(redirectURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("invalid redirect_url %q", netutil.RedactURLHost(redirectURL))
	}
	return u.Scheme + "://" + u.Host + "/sso/complete", nil
}

// ssoProviderNameProblem says why name cannot name an SSO provider, or "" when it
// can. A name with ':' could match another provider's "sso:<provider>:<subject>"
// accounts; config validation (validateSSOProviderNames) already refuses it at boot,
// this keeps it out of the provider map for any other caller.
func ssoProviderNameProblem(name string) string {
	switch {
	case name == "":
		return "SSO provider with no name"
	case strings.Contains(name, ":"):
		return fmt.Sprintf("SECURITY: SSO provider %q: the name contains ':', which separates provider and subject in an SSO account binding; rename it", name)
	}
	return ""
}

// buildSSOProviders discovers each configured provider and builds the resolved
// providers + a JWKS resolver over their issuers. A provider that is misconfigured
// or whose discovery fails is skipped with a warning (it must not block startup).
func buildSSOProviders(sso config.SSOConfig) (map[string]*core.SSOProvider, core.JWKSResolver, int) {
	return buildSSOProvidersWithTrust(sso, nil)
}

// buildSSOProvidersWithTrust is buildSSOProviders with each provider's CA trust
// (by provider name; absent = system roots). Each OIDC provider gets one client,
// built here, for its discovery, JWKS probe and token exchange, and the JWKS
// resolver gets the same roots for that provider's issuer.
func buildSSOProvidersWithTrust(sso config.SSOConfig, trust map[string]idpTrust) (map[string]*core.SSOProvider, core.JWKSResolver, int) { // NOSONAR -- cognitive complexity 23, suppress go:S3776
	providers := map[string]*core.SSOProvider{}
	jwksURIs := map[string]string{}
	ssoTrust := map[string]idpTrust{} // issuer -> trust, for the JWKS resolver
	for i := range sso.Providers {
		pc := sso.Providers[i]
		if problem := ssoProviderNameProblem(pc.Name); problem != "" {
			log.Printf("%s; skipping", problem)
			continue
		}
		// SAML providers are built from their own block (no OIDC discovery).
		if strings.EqualFold(pc.Type, "saml") {
			sp, err := buildSAMLProvider(pc)
			if err != nil {
				log.Printf("SSO provider %q (saml) misconfigured: %v; skipping", pc.Name, err)
				continue
			}
			completeURL, err := ssoCompleteURL(pc.SAML.ACSURL)
			if err != nil {
				log.Printf("SSO provider %q (saml): %v; skipping", pc.Name, err)
				continue
			}
			providers[pc.Name] = &core.SSOProvider{
				Name: pc.Name, Type: "saml", SAML: sp, CompleteURL: completeURL,
				AutoProvision: pc.AutoProvision, DefaultRole: pc.DefaultRole,
				TrustAssertedEmail:  pc.TrustAssertedEmail,
				IdPAdministersEmail: pc.IdPAdministersEmail,
				GroupSync:           pc.GroupSync, GroupRoleMap: pc.GroupRoleMap,
			}
			continue
		}
		if pc.Issuer == "" || pc.ClientID == "" || pc.RedirectURL == "" {
			log.Printf("SSO provider %q misconfigured (issuer/client_id/redirect_url required); skipping", pc.Name)
			continue
		}
		client := ssoIdPHTTPClientWithRoots(trust[pc.Name].roots)
		disc, err := discoverOIDCWith(client, pc.Issuer, pc.TokenEndpointHosts...)
		if err != nil {
			log.Printf("SSO provider %q discovery failed: %s; skipping", pc.Name, describeSSOFailure(err))
			continue
		}
		if err := probeJWKSWith(client, disc.JWKSURI); err != nil {
			log.Printf("SSO provider %q jwks check failed: %s; the provider stays configured, logins through it fail until the key set is reachable", pc.Name, describeSSOFailure(err))
		}
		completeURL, err := ssoCompleteURL(pc.RedirectURL)
		if err != nil {
			log.Printf("SSO provider %q: %v; skipping", pc.Name, err)
			continue
		}
		scopes := pc.Scopes
		if len(scopes) == 0 {
			scopes = []string{"openid", "profile", "email"}
		}
		providers[pc.Name] = &core.SSOProvider{
			Name:     pc.Name,
			Issuer:   pc.Issuer,
			ClientID: pc.ClientID,
			OAuth: &oauth2.Config{
				ClientID:     pc.ClientID,
				ClientSecret: pc.GetClientSecret(),
				Endpoint:     oauth2.Endpoint{AuthURL: disc.AuthorizationEndpoint, TokenURL: disc.TokenEndpoint},
				RedirectURL:  pc.RedirectURL,
				Scopes:       scopes,
			},
			HTTPClient:          client,
			CompleteURL:         completeURL,
			AutoProvision:       pc.AutoProvision,
			DefaultRole:         pc.DefaultRole,
			IdPAdministersEmail: pc.IdPAdministersEmail,
			GroupSync:           pc.GroupSync,
			GroupsClaim:         pc.GroupsClaim,
			GroupRoleMap:        pc.GroupRoleMap,
		}
		jwksURIs[pc.Issuer] = disc.JWKSURI
		ssoTrust[pc.Issuer] = trust[pc.Name]
	}
	if len(providers) == 0 {
		return nil, nil, 0
	}
	// A JWKS resolver is only needed for OIDC providers; a SAML-only deployment has none.
	if len(jwksURIs) == 0 {
		return providers, nil, len(providers)
	}
	resolver, err := core.NewHTTPJWKSResolverWithRoots(jwksURIs, issuerRoots(ssoTrust, jwksURIs))
	if err != nil {
		log.Printf("SSO disabled: jwks resolver init failed: %v", err)
		return nil, nil, 0
	}
	return providers, resolver, len(providers)
}

// buildSAMLProvider constructs a SAML Service Provider from its config block, reading
// the IdP metadata inline or from a file.
func buildSAMLProvider(pc config.SSOProviderConfig) (*samlpkg.Provider, error) {
	if pc.SAML == nil {
		return nil, fmt.Errorf("missing saml config block")
	}
	metaXML := []byte(pc.SAML.IDPMetadataXML)
	if len(metaXML) == 0 && pc.SAML.IDPMetadataFile != "" {
		b, err := secretenv.ReadRegularFile("idp_metadata_file", pc.SAML.IDPMetadataFile) // operator-provided metadata path; a FIFO is refused, not waited on
		if err != nil {
			return nil, fmt.Errorf("read idp_metadata_file: %w", err)
		}
		metaXML = b
	}
	return samlpkg.NewProvider(samlpkg.Config{
		Name:              pc.Name,
		IDPMetadataXML:    metaXML,
		SPEntityID:        pc.SAML.SPEntityID,
		ACSURL:            pc.SAML.ACSURL,
		AllowIDPInitiated: pc.SAML.AllowIDPInitiated,
		EmailAttr:         pc.SAML.EmailAttribute,
		NameAttr:          pc.SAML.NameAttribute,
		GroupsAttr:        pc.SAML.GroupsAttribute,
	})
}

// maxDiscoveryRedirects is the number of requests (the original plus followed
// redirects) after which a further discovery redirect is refused.
const maxDiscoveryRedirects = 3
