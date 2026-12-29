// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	registerOracleAByDesign("post_auth_mfa_verify_withtransaction", oracleAByDesignError{
		op:            "REST POST /auth/mfa/verify",
		method:        "WithTransaction",
		kind:          faultstorage.KindError,
		nth:           1,
		tables:        []string{"LoginAttempt", "MFASecret"},
		outcomeLogs:   []string{"AuditEvent"},
		acceptState:   mfaVerifyStepReleasedDenialState,
		designComment: sessionTxPostVerdictDesign,
		provingTest:   "server/http/handlers/TestVerifyMFA_SessionTxFaultCostsTheSameAsAWrongCode/WithTransaction/error (response, lockout, slot, audit trail, no session); " + sessionTxPostVerdictDriveTest,
		why:           sessionTxPostVerdictWhy + " " + mfaVerifyStepReleasedWhy,
	})
}
