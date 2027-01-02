package config

// IdentityProvidersConfig holds settings shared by every request Keyorix makes
// to an identity provider: the machine-federation issuers (oidc.issuers[]) and
// the human SSO providers (sso.providers[]) (ADR-075 Decision 1).
type IdentityProvidersConfig struct {
	// CABundleFile is a PEM file of CA certificates ADDED to the system roots for
	// requests to an identity provider only: OIDC discovery, the JWKS fetch and
	// the SSO token exchange. Other outbound calls (connectors, webhooks, LDAP,
	// SAML metadata) never see it. An entry's own ca_bundle_file overrides it for
	// that entry. Empty (default): the system roots only, as before. An
	// unreadable file, or one with no certificate, stops start-up.
	CABundleFile string `yaml:"ca_bundle_file"`
}
