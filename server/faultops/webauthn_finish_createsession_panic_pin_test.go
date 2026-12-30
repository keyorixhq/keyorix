package faultops

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// TestWebAuthnFinishCreateSessionPanic_RowPinsTheFailedAssertionAnswer proves the
// wrongCredentialResponse of post_auth_webauthn_login_finish_createsession_panic:
// the real run matches the row, and the same end state answered any other way
// (the Recovery 500 a panic that escaped would give, a reported success) does not.
func TestWebAuthnFinishCreateSessionPanic_RowPinsTheFailedAssertionAnswer(t *testing.T) {
	const op = "REST POST /auth/webauthn/login/finish"
	in, outcome, reason := driveFaultCase(t, op, "CreateSession", 1, faultstorage.KindPanic)
	if outcome != driveObserved {
		t.Fatalf("CreateSession#1/panic was not observed (%s: %s)", outcome, reason)
	}
	matches := func(in oracleInput) bool {
		got := oracleAErrorByDesign(in, diffTables(in.before, in.after))
		return got != nil && got.op == op && got.method == "CreateSession" && got.kind == faultstorage.KindPanic && got.nth == 1
	}
	t.Run("green: the real run matches and is the failed-assertion answer", func(t *testing.T) {
		if in.result.Detail != wrongWebAuthnAssertionResponse {
			t.Fatalf("the panic is answered %q, want the failed-assertion 401", in.result.Detail)
		}
		if !matches(in) {
			t.Fatalf("the real run does not match its row: %q %v", in.result.Detail, diffTables(in.before, in.after))
		}
	})
	t.Run("red: answered with the Recovery 500", func(t *testing.T) {
		bad := in
		bad.result.Detail = "HTTP 500: {\"code\":500,\"error\":\"Internal\",\"message\":\"Internal Server Error\",\"success\":false}\n"
		if matches(bad) {
			t.Fatal("the row accepts a panic answered with a 500")
		}
	})
	t.Run("red: reported as a success", func(t *testing.T) {
		bad := in
		bad.result.Success = true
		if matches(bad) {
			t.Fatal("the row accepts a reported success")
		}
	})
}
