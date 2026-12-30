// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	// The panic kind of the lock re-check: the case #6274 fixed (a panic here
	// answered a correct password 500 against a wrong one's 401).
	registerOracleAByDesign("post_auth_login_lockout_on_lockuserforupdate_panic", oracleAByDesignError{
		op: loginLockoutOnOpKey, method: "LockUserForUpdate", kind: faultstorage.KindPanic, nth: 1,
		tables: []string{"LoginAttempt", "User"}, outcomeLogs: []string{"AuditEvent"},
		wrongCredentialResponse: wrongPasswordResponse,
		acceptState:             lockoutOnRefusedState,
		designComment:           lockoutOnDesign,
		provingTest:             lockoutOnProvingTest,
		why:                     lockoutOnWhy,
	})
}
