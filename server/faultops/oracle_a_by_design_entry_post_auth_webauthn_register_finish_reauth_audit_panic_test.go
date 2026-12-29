// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

// The panic kind of post_auth_webauthn_register_finish_reauth_audit: a panic
// in the fail-closed mfa.reauth_verified write is answered and charged exactly
// like its error (TestReauthAuditPanic_AnsweredLikeItsError), the same
// decision the DELETE passkey row made for all three kinds.
func init() {
	registerOracleAByDesign("post_auth_webauthn_register_finish_reauth_audit_panic", oracleAByDesignError{
		op: webauthnRegisterFinishOpKey, method: "LogAuditEvent", kind: faultstorage.KindPanic, nth: 1,
		tables: []string{"LoginAttempt"}, outcomeLogs: []string{"AuditEvent"},
		wrongCredentialResponse: wrongRegisterFinishPasswordResponse,
		designComment:           webauthnRegisterReauthAuditDesign,
		provingTest:             webauthnRegisterReauthAuditProvingTest + "; server/faultops/TestReauthAuditPanic_AnsweredLikeItsError",
		why:                     webauthnRegisterReauthAuditWhy,
	})
}
