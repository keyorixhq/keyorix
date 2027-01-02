package core

func init() {
	registerPreProofIdentityEntryPoint("webauthn.go:FinishWebAuthnPasswordlessLoginPending", preProofIdentityRow{
		class: identityPreProof,
		why:   "discoverable passkey login resolves the account from the attacker-chosen user handle; the state gate runs only after the assertion verifies, and a failed assertion writes one webauthn.failed row without a user id",
		proofs: []string{
			"TestPreProofPasswordlessLogin_BlockedAnswersLikeUnknown",
		},
	})
}
