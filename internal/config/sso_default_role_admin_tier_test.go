package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// #6526: an enabled SSO provider with auto_provision on and an administrator-tier
// default_role is refused at config load (cfg.Validate, which the server runs
// before it starts). Only the names are checked here; a custom admin-tier role
// is refused at start-up (server wireSSODefaultRoleRefusal).

func ssoDefaultRoleConfig(enabled, autoProvision bool, defaultRole string) *Config {
	c := &Config{}
	c.SSO.Enabled = enabled
	c.SSO.Providers = []SSOProviderConfig{{
		Name: "okta", Issuer: "https://idp.invalid", ClientID: "keyorix",
		ClientSecret: "s3cret-client-value", RedirectURL: "https://keyorix.example.com/auth/sso/okta/callback",
		AutoProvision: autoProvision, DefaultRole: defaultRole,
	}}
	return c
}

func TestValidateSSOSection_RefusesAdminTierDefaultRoleWithAutoProvision(t *testing.T) {
	for _, role := range []string{"super_admin", "admin", "system_admin", "project_admin"} {
		for _, spelled := range []string{role, "  " + role + " "} {
			t.Run(spelled, func(t *testing.T) {
				err := validateSSOSection(ssoDefaultRoleConfig(true, true, spelled))
				require.Error(t, err)
				msg := err.Error()
				for _, want := range []string{`"okta"`, "default_role " + role + " ", "auto_provision",
					"administrator-tier", "system_viewer", "auto_provision: false", "grant administrator roles to named accounts explicitly"} {
					require.Contains(t, msg, want)
				}
				for _, secret := range []string{"s3cret-client-value", "idp.invalid", "keyorix.example.com"} {
					require.NotContains(t, msg, secret, "the refusal names the provider, the field and the role only")
				}
			})
		}
	}
}

func TestValidateSSOSection_NamesEveryAdminTierProvider(t *testing.T) {
	c := ssoDefaultRoleConfig(true, true, "system_admin")
	c.SSO.Providers = append(c.SSO.Providers,
		SSOProviderConfig{Name: "azure", AutoProvision: true, DefaultRole: "super_admin"},
		SSOProviderConfig{Name: "google", AutoProvision: true, DefaultRole: "system_viewer"})
	err := validateSSOSection(c)
	require.Error(t, err)
	require.Contains(t, err.Error(), `"okta": default_role system_admin`)
	require.Contains(t, err.Error(), `"azure": default_role super_admin`)
	require.NotContains(t, err.Error(), `"google"`)
}

func TestValidateSSOSection_AcceptsDefaultRoleThatGrantsNoAdmin(t *testing.T) {
	for name, c := range map[string]*Config{
		"admin role, auto_provision off":   ssoDefaultRoleConfig(true, false, "system_admin"),
		"admin role, sso disabled":         ssoDefaultRoleConfig(false, true, "system_admin"),
		"system_viewer, auto_provision on": ssoDefaultRoleConfig(true, true, "system_viewer"),
		"unset, auto_provision on":         ssoDefaultRoleConfig(true, true, ""),
		"custom role, auto_provision on":   ssoDefaultRoleConfig(true, true, "onboarding"),
		// Role names resolve by exact match at login (GetRoleByName does not
		// fold), so this names no role and JIT provisioning refuses it.
		"case variant, auto_provision on": ssoDefaultRoleConfig(true, true, strings.ToUpper("system_admin")),
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, validateSSOSection(c))
		})
	}
}

// The refusal is part of Validate, the check the server runs before it starts.
func TestValidate_RefusesAdminTierSSODefaultRole(t *testing.T) {
	withSSO := func(autoProvision bool) *Config {
		c := validLocalConfig()
		c.SSO = ssoDefaultRoleConfig(true, autoProvision, "system_admin").SSO
		return c
	}
	err := withSSO(true).Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), `sso provider "okta": default_role system_admin is an administrator-tier role`)
	require.NoError(t, withSSO(false).Validate(), "the same provider with auto_provision off starts")
}
