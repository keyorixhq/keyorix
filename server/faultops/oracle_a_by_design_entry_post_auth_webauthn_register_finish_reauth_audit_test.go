// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// #5209: FinishWebAuthnRegistration's requireReauth writes mfa.reauth_verified
// fail closed (#4718). LogAuditEvent#1 on this op is that row: when it does not
// persist, the password matched but the registration is refused like a wrong
// password. The registration itself has not started (ConsumeWebAuthnSession and
// the passkey transaction come later), so no passkey, no WebAuthnEnabled flag and
// no consumed WebAuthn session; only the kept LoginAttempt slot and the mfa.error
// row differ, and the same ceremony completes on retry. Pinned to
// LogAuditEvent#1; the passkey and its webauthn.registered row (LogAuditEvent#2)
// commit in one transaction (#4718), guarded under IO faults by
// TestWebAuthnRegisterFinish_IOFaults_NoPasskeyWithoutItsAuditRow. Same decision
// as /api/v1/auth/mfa/activate (#5087); no ADR covers ambiguous commits, the
// decision is #4718's fail-closed re-auth row and #2880's wrong-credential answer.
const (
	webauthnRegisterReauthAuditDesign = "internal/core/mfa.go requireReauth: \"The re-auth is the caller's licence to " +
		"change a factor: one that cannot be audited is not granted (#4718) ... audited mfa.error, counted, answered " +
		"like a wrong code\"; FinishWebAuthnRegistration calls it before ConsumeWebAuthnSession and its passkey transaction"
	webauthnRegisterReauthAuditProvingTest = "internal/core/TestFinishWebAuthnRegistration_ReauthAuditOutage_RefusedLikeAWrongPassword " +
		"(response parity with a wrong password, lockout counted, mfa.error, no passkey, session still usable)"
	webauthnRegisterReauthAuditWhy = "The password matched but its mfa.reauth_verified row was not recorded, so the " +
		"registration is refused and costs exactly what a wrong password costs: the same 400, the LoginAttempt slot " +
		"kept, the lockout counted. Answering or charging it differently would tell an attacker the password was " +
		"right. The AuditEvent is mfa.error (plus the reauth row itself when its commit landed unacknowledged). " +
		"No passkey, WebAuthn flag or session change has run, and the WebAuthn session is not consumed."
)

const webauthnRegisterFinishOpKey = "REST POST /api/v1/auth/webauthn/register/finish"

// wrongRegisterFinishPasswordResponse is what a wrong password gets on
// /api/v1/auth/webauthn/register/finish (re-derived by
// TestOracleAByDesign_WrongCredentialOutcomesAreReal).
const wrongRegisterFinishPasswordResponse = "HTTP 400: {\"code\":400,\"error\":\"Error\",\"message\":\"invalid code or password\",\"success\":false}\n"

func init() {
	registerOracleAByDesign("post_auth_webauthn_register_finish_reauth_audit", oracleAByDesignError{
		op: webauthnRegisterFinishOpKey, method: "LogAuditEvent", kind: faultstorage.KindError, nth: 1,
		tables: []string{"LoginAttempt"}, outcomeLogs: []string{"AuditEvent"},
		wrongCredentialResponse: wrongRegisterFinishPasswordResponse,
		designComment:           webauthnRegisterReauthAuditDesign,
		provingTest:             webauthnRegisterReauthAuditProvingTest,
		why:                     webauthnRegisterReauthAuditWhy,
	})
	// The re-auth is the account password (the fixture has no second factor); the
	// session and attestation are the catalog's valid ones, so only the password is wrong.
	wrongCredentialRequests[webauthnRegisterFinishOpKey] = func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
		credBody, err := specRegistrationAttestationBody()
		if err != nil {
			return opResult{}, err
		}
		st, body, err := httpJSON(ctx, w, http.MethodPost, "/api/v1/auth/webauthn/register/finish", map[string]any{
			"webauthn_session": state.(string),
			"name":             "fuzz-passkey",
			"password":         faultAdminPassword + "-wrong",
			"credential":       json.RawMessage(credBody),
		})
		if err != nil {
			return opResult{}, err
		}
		return httpResult(st, body), nil
	}
}
