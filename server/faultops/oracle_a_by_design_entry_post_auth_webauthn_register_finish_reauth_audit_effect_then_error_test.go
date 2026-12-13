// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	// #5209, the commit-ack-lost shape of post_auth_webauthn_register_finish_reauth_audit.
	registerOracleAByDesign("post_auth_webauthn_register_finish_reauth_audit_effect_then_error", oracleAByDesignError{
		op: webauthnRegisterFinishOpKey, method: "LogAuditEvent", kind: faultstorage.KindEffectThenError, nth: 1,
		tables: []string{"LoginAttempt"}, outcomeLogs: []string{"AuditEvent"},
		wrongCredentialResponse: wrongRegisterFinishPasswordResponse,
		designComment:           webauthnRegisterReauthAuditDesign,
		provingTest:             webauthnRegisterReauthAuditProvingTest,
		why:                     webauthnRegisterReauthAuditWhy,
	})
}
