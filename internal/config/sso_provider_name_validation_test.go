package config

import (
	"strings"
	"testing"
)

// An SSO provider name with ':' is refused by the sso: Validate step, and the error
// names every offending provider. Checked through validateSSOSection, the step
// Validate runs, so the test reaches the refusal the way a boot does.
func TestValidateSSOSection_RefusesProviderNameWithColon(t *testing.T) {
	c := &Config{SSO: SSOConfig{Enabled: true, Providers: []SSOProviderConfig{
		{Name: "corp", Type: "oidc", Issuer: "https://idp.example", ClientID: "a"},
		{Name: "corp:x", Type: "oidc", Issuer: "https://idp.example", ClientID: "b"},
		{Name: ":lead", Type: "saml", SAML: &SAMLProviderConfig{}},
	}}}
	err := validateSSOSection(c)
	if err == nil {
		t.Fatal("a provider name containing ':' must be refused")
	}
	for _, want := range []string{`"corp:x"`, `":lead"`, "contain ':'", "rename the provider"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error must contain %q, got: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), `"corp",`) || strings.HasSuffix(err.Error(), `"corp"`) {
		t.Errorf("error must not name the valid provider corp, got: %v", err)
	}
}

// The refusal holds with sso.enabled false too: the name is refused, not just unused.
func TestValidateSSOSection_RefusesProviderNameWithColonWhenDisabled(t *testing.T) {
	c := &Config{SSO: SSOConfig{Providers: []SSOProviderConfig{{Name: "a:b"}}}}
	if err := validateSSOSection(c); err == nil || !strings.Contains(err.Error(), `"a:b"`) {
		t.Fatalf("a provider name containing ':' must be refused with sso disabled, got: %v", err)
	}
}

// Names in use today pass unchanged, including one that is a prefix of another.
func TestValidateSSOSection_AllowsValidProviderNames(t *testing.T) {
	c := &Config{SSO: SSOConfig{Enabled: true, Providers: []SSOProviderConfig{
		{Name: "okta", Type: "oidc", Issuer: "https://okta.example", ClientID: "a"},
		{Name: "okta-prod", Type: "oidc", Issuer: "https://okta.example", ClientID: "b"},
		{Name: "azure_ad", Type: "oidc", Issuer: "https://login.example", ClientID: "c"},
		{Name: "Corp.SAML", Type: "saml", SAML: &SAMLProviderConfig{}},
	}}}
	if err := validateSSOSection(c); err != nil {
		t.Fatalf("valid provider names must pass: %v", err)
	}
}
