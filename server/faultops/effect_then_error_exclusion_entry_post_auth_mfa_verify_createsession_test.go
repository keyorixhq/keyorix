// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

func init() {
	// AUDIT-FAILCLOSED-LOGIN-1 (#4718): the MFA login's session insert runs inside its
	// audited transaction (mintAuditedLoginSession), so an effect-then-error insert
	// rolls back with it and the request ends exactly like
	// post_auth_mfa_verify_createsession (the KindError by-design row): no session,
	// the slot counted (LoginAttempt) and the TOTP step given back as step-1
	// (MFASecret). Proving tests: TestMFAVerifyCreateSessionEffectThenError_RollsBackLikeTheError
	// (the real run) and TestMFAVerifyCreateSessionEffectThenError_AcceptStateRefusesWorseEndStates
	// (acceptState refuses a session left behind, a success audit row, an MFASecret
	// change outside LastUsedStep). The two excluded tables are otherwise invisible
	// to oracle (d), so acceptState names the end state the row accepts.
	registerEffectThenErrorExclusion("post_auth_mfa_verify_createsession", effectThenErrorExclusion{
		op: "REST POST /auth/mfa/verify", method: "CreateSession", tables: []string{"LoginAttempt", "MFASecret"},
		acceptState: mfaVerifyStepReleasedDenialState,
	})
}
