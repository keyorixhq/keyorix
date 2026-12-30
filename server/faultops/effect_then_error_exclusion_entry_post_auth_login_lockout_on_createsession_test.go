// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

func init() {
	// Same as post_auth_login_createsession: the session insert runs inside the
	// transaction that writes its auth.login row, so an effect-then-error insert
	// rolls back with it. With the lockout on, the refused login also counts one
	// failure against the account (User).
	registerEffectThenErrorExclusion("post_auth_login_lockout_on_createsession", effectThenErrorExclusion{
		op: loginLockoutOnOpKey, method: "CreateSession", tables: []string{"LoginAttempt", "User"},
		acceptState: lockoutOnRefusedState,
	})
}
