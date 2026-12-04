// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

// #5087: ActivateMFA's requireReauth writes mfa.reauth_verified fail closed
// (#4718). LogAuditEvent#1 on this op is that row: when it does not persist, the
// password matched but the activation is refused like a wrong password. The
// activation itself has not started (its MarkTOTPStepUsed and transaction come
// later), so MFA state is untouched; only the kept LoginAttempt slot and the
// mfa.error row differ. Pinned to LogAuditEvent#1; the activation's own
// mfa.activated row (LogAuditEvent#2) is covered by the consume-first entry.
const (
	mfaActivateReauthAuditDesign = "internal/core/mfa.go requireReauth: \"The re-auth is the caller's licence to " +
		"change a factor: one that cannot be audited is not granted (#4718) ... audited mfa.error, counted, answered " +
		"like a wrong code\"; ActivateMFA calls it before its own MarkTOTPStepUsed and activation transaction"
	mfaActivateReauthAuditProvingTest = "internal/core/TestActivateMFA_ReauthAuditOutage_RefusedLikeAWrongPassword " +
		"(response parity with a wrong password, lockout counted, mfa.error, MFA off, code still usable)"
	mfaActivateReauthAuditWhy = "The password matched but its mfa.reauth_verified row was not recorded, so the " +
		"activation is refused and costs exactly what a wrong password costs: the same 400, the LoginAttempt slot " +
		"kept, the lockout counted. Answering or charging it differently would tell an attacker the password was " +
		"right. The AuditEvent is mfa.error (plus the reauth row itself when its commit landed unacknowledged). " +
		"No factor, recovery code or session change has run."
)

func init() {
	registerOracleAByDesign("post_auth_mfa_activate_reauth_audit", oracleAByDesignError{
		op: "REST POST /api/v1/auth/mfa/activate", method: "LogAuditEvent", kind: faultstorage.KindError, nth: 1,
		tables: []string{"LoginAttempt"}, outcomeLogs: []string{"AuditEvent"},
		wrongCredentialResponse: wrongActivatePasswordResponse,
		designComment:           mfaActivateReauthAuditDesign,
		provingTest:             mfaActivateReauthAuditProvingTest,
		why:                     mfaActivateReauthAuditWhy,
	})
}

// wrongActivatePasswordResponse is what a wrong password gets on
// /api/v1/auth/mfa/activate (re-derived by TestOracleAByDesign_WrongCredentialOutcomesAreReal).
const wrongActivatePasswordResponse = "HTTP 400: {\"code\":400,\"error\":\"Error\",\"message\":\"invalid code or password\",\"success\":false}\n"
