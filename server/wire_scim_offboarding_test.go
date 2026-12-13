package main

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestSCIMOffboardingNames: only providers with scim_offboarding on are handed to core,
// and a name that could match another provider's "sso:<name>:" accounts is left off.
func TestSCIMOffboardingNames(t *testing.T) {
	sso := config.SSOConfig{Providers: []config.SSOProviderConfig{
		{Name: "okta", SCIMOffboarding: true},
		{Name: "entra"},                      // key off
		{Name: "", SCIMOffboarding: true},    // no name
		{Name: "a:b", SCIMOffboarding: true}, // contains ':'
		{Name: "a", SCIMOffboarding: true},   // "sso:a:" would match a:b's accounts
		{Name: "saml-corp", SCIMOffboarding: true, Type: "saml"},
	}}
	require.Equal(t, []string{"okta", "saml-corp"}, scimOffboardingNames(sso))
	require.Empty(t, scimOffboardingNames(config.SSOConfig{}))
}
