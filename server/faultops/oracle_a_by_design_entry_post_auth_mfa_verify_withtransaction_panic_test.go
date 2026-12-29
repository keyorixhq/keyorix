// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	registerOracleAByDesign("post_auth_mfa_verify_withtransaction_panic", oracleAByDesignError{
		op:                      "REST POST /auth/mfa/verify",
		method:                  "WithTransaction",
		kind:                    faultstorage.KindPanic,
		nth:                     1,
		tables:                  []string{"LoginAttempt", "MFASecret"},
		outcomeLogs:             []string{"AuditEvent"},
		wrongCredentialResponse: wrongTOTPCodeResponse,
		consumedBy:              "(*KeyorixCore).VerifyMFACredentials",
		consumedColumns:         map[string][]string{"MFASecret": {"LastUsedStep"}},
		acceptState:             postVerdictDenialState,
		designComment:           sessionTxPostVerdictDesign + "; " + writePanicDesign,
		provingTest:             "server/http/handlers/TestVerifyMFA_SessionTxFaultCostsTheSameAsAWrongCode/WithTransaction/panic (response, lockout, slot, audit trail, no session); " + sessionTxPostVerdictDriveTest + "; " + writePanicFamilyTest,
		why:                     sessionTxPostVerdictWhy + " " + writePanicWhy,
	})
}
