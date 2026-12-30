// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	// #3267 family: the panic kind of the post-verdict identity read. It carries
	// no wrongCredentialResponse although faultops has a wrong-assertion request
	// (wrongWebAuthnAssertionRequest): a failed assertion gets 401, but this read
	// fails with core.ErrLoginIdentityUnavailable, which the handler answers 503
	// storage_unavailable, so no wrong-credential response can pin it. acceptState
	// pins the state instead: no session, at most the request's one LoginAttempt
	// slot, and exactly one auth.login_error with Success false, so the pre-#3267
	// shape (the Recovery 500, diff [LoginAttempt] with no audit row) no longer
	// matches this row. TestPostVerdictIdentityReadPanic_AnsweredLikeItsError,
	// in default CI, still requires the panic's response, diff and AuditEvent
	// count to equal the error kind's.
	registerOracleAByDesign("post_auth_webauthn_login_finish_getuserpermissions_panic", oracleAByDesignError{
		op: "REST POST /auth/webauthn/login/finish", method: "GetUserPermissions", kind: faultstorage.KindPanic, nth: 1,
		tables: []string{"LoginAttempt"}, outcomeLogs: []string{"AuditEvent"},
		acceptState:   postVerdictDenialState,
		designComment: identityReadPanicDesign,
		provingTest: "internal/core/TestLoginIdentityReadPanic_DeniedLikeItsError/FinishWebAuthnLogin/GetUserPermissions; " +
			identityReadPanicFamilyTest + " (response byte-identical to the error kind's, through the real router)",
		why: identityReadPanicWhy,
	})
}
