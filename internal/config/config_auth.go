package config

type ClientConfig struct {
	// Deprecated: never read; setting it warns at start-up (ignoredSettingPaths).
	// Delete with Timeout and AuthConfig.Type after one minor release.
	Endpoint string     `yaml:"endpoint"`
	Auth     AuthConfig `yaml:"auth"`
	// Deprecated: never read; setting it warns at start-up (ignoredSettingPaths).
	Timeout string `yaml:"timeout"`
}

type AuthConfig struct {
	// Deprecated: never read; setting it warns at start-up (ignoredSettingPaths).
	Type   string `yaml:"type"`    // "none", "api_key"
	APIKey string `yaml:"api_key"` // use KEYORIX_API_KEY env var instead
}

// OIDCConfig is the trusted-issuer allowlist for machine-identity federation.
type OIDCConfig struct {
	Enabled bool               `yaml:"enabled"`
	Issuers []OIDCIssuerConfig `yaml:"issuers"`
}

// OIDCIssuerConfig describes one trusted token issuer.
type OIDCIssuerConfig struct {
	Name      string   `yaml:"name"`      // operator label
	Issuer    string   `yaml:"issuer"`    // must equal the JWT `iss` exactly
	JWKSURI   string   `yaml:"jwks_uri"`  // where the issuer's signing keys live
	Audiences []string `yaml:"audiences"` // the JWT `aud` must contain one of these
	// MaxTokenAgeSeconds bounds (now - iat) for a token from this issuer; unset/0
	// uses a 24h default. exp alone doesn't bound how long ago a token was
	// minted, so without this a far-future-exp token (misconfigured or
	// malicious issuer) would verify indefinitely.
	MaxTokenAgeSeconds int `yaml:"max_token_age_seconds"`
	// CABundleFile overrides identity_providers.ca_bundle_file for this issuer's
	// JWKS fetch: a PEM file of CA certificates added to the system roots. Empty:
	// the shared default, or the system roots only when that is empty too.
	CABundleFile string `yaml:"ca_bundle_file"`
}

// GetAPIKey returns the resolved API key, preferring the environment variable.
func (a *AuthConfig) GetAPIKey() string {
	return resolveSecret("KEYORIX_API_KEY", a.APIKey)
}
