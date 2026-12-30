// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	registerOracleAByDesign("post_auth_login_lockout_on_getuserpermissions_panic", oracleAByDesignError{
		op: loginLockoutOnOpKey, method: "GetUserPermissions", kind: faultstorage.KindPanic, nth: 1,
		tables: []string{"LoginAttempt", "User"}, outcomeLogs: []string{"AuditEvent"},
		wrongCredentialResponse: wrongPasswordResponse,
		acceptState:             lockoutOnRefusedState,
		designComment:           lockoutOnDesign + " " + identityReadPanicDesign,
		provingTest:             lockoutOnProvingTest + "; " + identityReadPanicFamilyTest,
		why:                     lockoutOnWhy,
	})
}
