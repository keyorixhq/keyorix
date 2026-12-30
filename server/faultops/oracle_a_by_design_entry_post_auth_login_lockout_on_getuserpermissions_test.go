// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	registerOracleAByDesign("post_auth_login_lockout_on_getuserpermissions", oracleAByDesignError{
		op: loginLockoutOnOpKey, method: "GetUserPermissions", kind: faultstorage.KindError, nth: 1,
		tables: []string{"LoginAttempt", "User"}, outcomeLogs: []string{"AuditEvent"},
		wrongCredentialResponse: wrongPasswordResponse,
		acceptState:             lockoutOnRefusedState,
		designComment:           lockoutOnDesign + " " + loginPostVerdictDesign,
		provingTest:             lockoutOnProvingTest,
		why:                     lockoutOnWhy,
	})
}
