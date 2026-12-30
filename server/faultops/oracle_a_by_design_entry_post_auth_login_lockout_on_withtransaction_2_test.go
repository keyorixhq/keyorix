// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	registerOracleAByDesign("post_auth_login_lockout_on_withtransaction_2", oracleAByDesignError{
		op: loginLockoutOnOpKey, method: "WithTransaction", kind: faultstorage.KindError, nth: 2,
		tables: []string{"LoginAttempt", "User"}, outcomeLogs: []string{"AuditEvent"},
		wrongCredentialResponse: wrongPasswordResponse,
		acceptState:             lockoutOnRefusedState,
		designComment:           lockoutOnDesign + " " + sessionTxPostVerdictDesign,
		provingTest:             lockoutOnProvingTest + "; " + sessionTxPostVerdictDriveTest,
		why:                     lockoutOnWhy,
	})
}
