// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	registerOracleAByDesign("post_auth_login_withtransaction_panic", oracleAByDesignError{
		op:                      "REST POST /auth/login",
		method:                  "WithTransaction",
		kind:                    faultstorage.KindPanic,
		nth:                     1,
		tables:                  []string{"LoginAttempt"},
		outcomeLogs:             []string{"AuditEvent"},
		wrongCredentialResponse: wrongPasswordResponse,
		acceptState:             postVerdictDenialState,
		designComment:           sessionTxPostVerdictDesign + "; " + writePanicDesign,
		provingTest:             "server/http/handlers/TestLogin_SessionTxFaultCostsTheSameAsAWrongPassword/WithTransaction/panic (response, lockout, slot, audit trail, no session); " + sessionTxPostVerdictDriveTest + "; " + writePanicFamilyTest,
		why:                     sessionTxPostVerdictWhy,
	})
}
