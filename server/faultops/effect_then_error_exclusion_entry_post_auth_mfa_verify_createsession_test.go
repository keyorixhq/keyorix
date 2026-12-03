// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

func init() {
	// AUDIT-FAILCLOSED-LOGIN-1 (#4718): the MFA login's session insert runs inside its
	// audited transaction (mintAuditedLoginSession), so an effect-then-error insert
	// rolls back with it and the request ends exactly like
	// post_auth_mfa_verify_createsession (the KindError by-design row): no session,
	// the slot counted (LoginAttempt) and the TOTP step given back as step-1
	// (MFASecret). Proving test: TestMFAVerifyCreateSessionEffectThenError_RollsBackLikeTheError.
	registerEffectThenErrorExclusion("post_auth_mfa_verify_createsession", effectThenErrorExclusion{
		op: "REST POST /auth/mfa/verify", method: "CreateSession", tables: []string{"LoginAttempt", "MFASecret"},
	})
}
