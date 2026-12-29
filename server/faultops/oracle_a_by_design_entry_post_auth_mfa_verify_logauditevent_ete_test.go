// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	registerOracleAByDesign("post_auth_mfa_verify_logauditevent_ete", oracleAByDesignError{
		op:                      "REST POST /auth/mfa/verify",
		method:                  "LogAuditEvent",
		kind:                    faultstorage.KindEffectThenError,
		nth:                     1,
		tables:                  []string{"LoginAttempt", "MFASecret"},
		outcomeLogs:             []string{"AuditEvent"},
		wrongCredentialResponse: wrongTOTPCodeResponse,
		consumedBy:              "(*KeyorixCore).VerifyMFACredentials",
		consumedColumns:         map[string][]string{"MFASecret": {"LastUsedStep"}},
		acceptState:             mfaVerifyStepReleasedDenialState,
		designComment:           sessionTxPostVerdictDesign + "; " + sessionTxEffectThenErrorDesign,
		provingTest:             "server/http/handlers/TestVerifyMFA_SessionTxFaultCostsTheSameAsAWrongCode/LogAuditEvent/effect-then-error (response, lockout, slot, audit trail, no session); " + sessionTxPostVerdictDriveTest,
		why:                     sessionTxPostVerdictWhy + " " + mfaVerifyStepReleasedWhy,
	})
}
