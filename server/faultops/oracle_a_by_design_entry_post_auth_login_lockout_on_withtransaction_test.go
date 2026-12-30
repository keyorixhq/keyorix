// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	// WithTransaction #1 is the lock re-check's transaction, #2 the session
	// transaction; both end as a refused login (the second pair of rows below).
	registerOracleAByDesign("post_auth_login_lockout_on_withtransaction", oracleAByDesignError{
		op: loginLockoutOnOpKey, method: "WithTransaction", kind: faultstorage.KindError, nth: 1,
		tables: []string{"LoginAttempt", "User"}, outcomeLogs: []string{"AuditEvent"},
		wrongCredentialResponse: wrongPasswordResponse,
		acceptState:             lockoutOnRefusedState,
		designComment:           lockoutOnDesign + " " + sessionTxPostVerdictDesign,
		provingTest:             lockoutOnProvingTest + "; " + sessionTxPostVerdictDriveTest,
		why:                     lockoutOnWhy,
	})
}
