// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	// #5087, the commit-ack-lost shape of post_auth_mfa_activate_reauth_audit.
	registerOracleAByDesign("post_auth_mfa_activate_reauth_audit_effect_then_error", oracleAByDesignError{
		op: "REST POST /api/v1/auth/mfa/activate", method: "LogAuditEvent", kind: faultstorage.KindEffectThenError, nth: 1,
		tables: []string{"LoginAttempt"}, outcomeLogs: []string{"AuditEvent"},
		wrongCredentialResponse: wrongActivatePasswordResponse,
		designComment:           mfaActivateReauthAuditDesign,
		provingTest:             mfaActivateReauthAuditProvingTest,
		why:                     mfaActivateReauthAuditWhy,
	})
}
