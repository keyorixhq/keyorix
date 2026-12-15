// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

func init() {
	// FAULTOPS-COVERAGE-1 (#5335): the oracle (d) side of
	// oracle_a_by_design_entry_webauthn_begin_login_budget_slot_test.go. A read on
	// POST /auth/webauthn/login/begin that reports an error after its effect ends the
	// request like the plain error: no ceremony row, and the per-IP login slot the
	// handler reserved before it stays counted (#2936), so the only difference from the
	// pre-fault state is the LoginAttempt counter row.
	for _, method := range []string{"GetActiveMFAChallenge", "GetUser", "ListWebAuthnCredentials"} {
		registerEffectThenErrorExclusion("post_auth_webauthn_login_begin_"+method, effectThenErrorExclusion{
			op: restWebAuthnLoginBeginKey, method: method, tables: []string{"LoginAttempt"},
		})
	}
}
