// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	// #3277: the panic kind of the session insert on WebAuthn login finish.
	// The row pins wrongCredentialResponse (faultops has a failed-assertion
	// request, wrongWebAuthnAssertionRequest), so it refuses an answer that is
	// not the failed-assertion 401 itself; TestPostVerdictWritePanic_AnsweredLikeItsError
	// still requires it to match the error kind, and internal/core's
	// TestLoginWritePanic_DeniedLikeItsError compares it with a failed assertion.
	registerOracleAByDesign("post_auth_webauthn_login_finish_createsession_panic", oracleAByDesignError{
		op: "REST POST /auth/webauthn/login/finish", method: "CreateSession", kind: faultstorage.KindPanic, nth: 1,
		tables: []string{"LoginAttempt"}, outcomeLogs: []string{"AuditEvent"},
		wrongCredentialResponse: wrongWebAuthnAssertionResponse,
		designComment:           writePanicDesign,
		provingTest: "internal/core/TestLoginWritePanic_DeniedLikeItsError/FinishWebAuthnLogin; " +
			"server/http/handlers/TestFinishWebAuthnLogin_PanicKeepsTheSlotOnlyAfterTheVerdict/CreateSession; " +
			writePanicFamilyTest,
		why: writePanicWhy + " The AuditEvent is auth.login_error, as for the error kind.",
	})
}
