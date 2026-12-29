// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	registerOracleAByDesign("post_auth_login_logauditevent_ete", oracleAByDesignError{
		op:                      "REST POST /auth/login",
		method:                  "LogAuditEvent",
		kind:                    faultstorage.KindEffectThenError,
		nth:                     1,
		tables:                  []string{"LoginAttempt"},
		outcomeLogs:             []string{"AuditEvent"},
		wrongCredentialResponse: wrongPasswordResponse,
		acceptState:             postVerdictDenialState,
		designComment:           sessionTxPostVerdictDesign + "; " + sessionTxEffectThenErrorDesign,
		provingTest:             "server/http/handlers/TestLogin_SessionTxFaultCostsTheSameAsAWrongPassword/LogAuditEvent/effect-then-error (response, lockout, slot, audit trail, no session); " + sessionTxPostVerdictDriveTest,
		why:                     sessionTxPostVerdictWhy,
	})
}
