package faultops

import (
	"testing"
)

// TestReauthAuditPanic_AnsweredLikeItsError: on the ops whose requireReauth
// writes mfa.reauth_verified fail closed as LogAuditEvent#1 (the rows sharing
// webauthnRegisterReauthAuditDesign), a panic in that write must have its own
// reviewed row and be answered and charged exactly like the error kind: the
// same response, the same diverged tables, the same number of audit rows, no
// session. A 500 instead would tell the caller the password was right.
func TestReauthAuditPanic_AnsweredLikeItsError(t *testing.T) {
	var population []oracleAByDesignError
	for _, e := range oracleAByDesignErrors {
		if e.kind.String() == "error" && e.method == "LogAuditEvent" && e.nth == 1 && e.designComment == webauthnRegisterReauthAuditDesign {
			population = append(population, e)
		}
	}
	// Calibration: register/finish and DELETE passkey.
	if len(population) != 2 {
		t.Fatalf("%d re-auth audit KindError rows, want 2 (register/finish, DELETE passkey)", len(population))
	}
	for _, e := range population {
		t.Run(e.op, func(t *testing.T) { requirePanicKindAnsweredLikeErrorKind(t, e, true) })
	}
}
