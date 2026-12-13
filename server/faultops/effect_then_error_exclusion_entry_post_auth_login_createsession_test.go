// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

func init() {
	// AUDIT-OUTAGE-FOLLOWUP-1 item 3: the password login's session insert runs inside
	// the transaction that writes its auth.login row (mintAuditedLoginSessionFor), so
	// an effect-then-error insert rolls back with it and the request ends exactly like
	// post_auth_login_createsession (the KindError by-design row): no session and the
	// slot counted (LoginAttempt). Proving test:
	// TestPasswordLoginCreateSessionEffectThenError_RollsBackLikeTheError.
	registerEffectThenErrorExclusion("post_auth_login_createsession", effectThenErrorExclusion{
		op: "REST POST /auth/login", method: "CreateSession", tables: []string{"LoginAttempt"},
	})
}
