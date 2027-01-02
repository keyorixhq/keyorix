package core

func init() {
	registerPreProofIdentityEntryPoint("auth.go:VerifyPasswordCredentials", preProofIdentityRow{
		class: identityPreProof,
		why:   "password login by username: the state gates run after the bcrypt compare, so a wrong password on a blocked account gets the unknown-username text and a dummy compare balances the cost",
		proofs: []string{
			"TestPreProofPasswordLogin_BlockedAnswersLikeUnknown",
			"FuzzKDFEnumerationOracle",
		},
	})
	registerPreProofIdentityEntryPoint("auth.go:RequestPasswordReset", preProofIdentityRow{
		class: identityPreProof,
		why:   "self-service reset by email: always answers nil; a blocked or inactive account gets no link, the same effect as an unknown address",
		proofs: []string{
			"TestPreProofPasswordReset_BlockedAnswersLikeUnknown",
		},
	})
}
