package core

func init() {
	const why = "SCIM provisioning behind the SCIM bearer token: the IdP is authenticated and owns the accounts it looks up"
	for _, fn := range []string{
		"FindSCIMUser",
		"checkSCIMEmailCollision",
		"deriveSCIMUsername",
	} {
		registerPreProofIdentityEntryPoint("scim.go:"+fn, preProofIdentityRow{class: identityAfterProof, why: why})
	}
}
