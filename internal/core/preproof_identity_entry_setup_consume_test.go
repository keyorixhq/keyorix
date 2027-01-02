package core

func init() {
	registerPreProofIdentityEntryPoint("setup_consume.go:completeInvitationAccept", preProofIdentityRow{
		class: identityAfterProof,
		why:   "runs after the single-use invitation token is consumed; the email is the invitation's, not the caller's choice, and an active or blocked existing account gets the same \"an account already exists\" text",
	})
	registerPreProofIdentityEntryPoint("setup_consume.go:deriveUsername", preProofIdentityRow{
		class: identityAfterProof,
		why:   "picks a free username while the invitation-token holder's account is created; the candidate is derived server-side, and the most the caller sees is a suffixed username (a taken name, active or blocked alike, after the token proof)",
	})
}
