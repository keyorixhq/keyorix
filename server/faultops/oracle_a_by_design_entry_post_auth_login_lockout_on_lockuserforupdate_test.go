// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	// The lock re-check after the password matched (recheckLoginLockFailClosed),
	// and the failure count that follows it (recordFailedLogin, a later
	// LockUserForUpdate). The first call is the re-check.
	registerOracleAByDesign("post_auth_login_lockout_on_lockuserforupdate", oracleAByDesignError{
		op: loginLockoutOnOpKey, method: "LockUserForUpdate", kind: faultstorage.KindError, nth: 1,
		tables: []string{"LoginAttempt", "User"}, outcomeLogs: []string{"AuditEvent"},
		wrongCredentialResponse: wrongPasswordResponse,
		acceptState:             lockoutOnRefusedState,
		designComment:           lockoutOnDesign,
		provingTest:             lockoutOnProvingTest,
		why:                     lockoutOnWhy,
	})
}
