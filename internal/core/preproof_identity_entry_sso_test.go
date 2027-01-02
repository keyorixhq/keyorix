package core

func init() {
	registerPreProofIdentityEntryPoint("sso.go:resolveSSOUser", preProofIdentityRow{
		class: identityPreProof,
		why:   "an IdP identity is matched to a never-linked local account by verified email: the IdP proves the email, not the local account, so a blocked local account must answer like an unknown one",
		// SSO-SUSPENDED-LINK-1: on main a blocked account is linked and then
		// refused with a different text. When #6497 merges, replace openFix with
		// proofs: TestSSOEmailLink_InactiveAccountRefusedAsUnknown.
		openFix: "#6497",
	})
}
