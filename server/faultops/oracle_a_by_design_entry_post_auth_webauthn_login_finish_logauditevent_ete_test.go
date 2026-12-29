// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// wrongWebAuthnAssertionResponse is what a failed assertion gets on
// /auth/webauthn/login/finish (re-derived by
// TestOracleAByDesign_WrongCredentialOutcomesAreReal through
// wrongWebAuthnAssertionRequest).
const wrongWebAuthnAssertionResponse = "HTTP 401: {\"code\":401,\"error\":\"Unauthorized\",\"message\":\"Assertion failed or challenge expired\",\"success\":false}\n"

// wrongWebAuthnAssertionRequest is the catalog ceremony with the assertion's
// signature corrupted: the webauthn analogue of a wrong password.
func wrongWebAuthnAssertionRequest(ctx context.Context, w *faultWorld, state any) (opResult, error) {
	st2 := state.([2]string)
	sig := mustFuzzHexDecode(fuzzSpecLoginSignatureHex)
	sig[len(sig)-1] ^= 0xff
	id := base64.RawURLEncoding.EncodeToString(fuzzSpecCredIDBytes)
	cred, err := json.Marshal(map[string]any{
		"id": id, "rawId": id, "type": "public-key",
		"response": map[string]any{
			"authenticatorData": base64.RawURLEncoding.EncodeToString(mustFuzzHexDecode(fuzzSpecLoginAuthenticatorDataHex)),
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(mustFuzzHexDecode(fuzzSpecLoginClientDataJSONHex)),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	})
	if err != nil {
		return opResult{}, err
	}
	st, body, err := httpJSON(ctx, w, http.MethodPost, "/auth/webauthn/login/finish", map[string]any{
		"mfa_challenge":    st2[0],
		"webauthn_session": st2[1],
		"credential":       json.RawMessage(cred),
	})
	if err != nil {
		return opResult{}, err
	}
	return httpResult(st, body), nil
}

func init() {
	registerOracleAByDesign("post_auth_webauthn_login_finish_logauditevent_ete", oracleAByDesignError{
		op:                      "REST POST /auth/webauthn/login/finish",
		method:                  "LogAuditEvent",
		kind:                    faultstorage.KindEffectThenError,
		nth:                     1,
		tables:                  []string{"LoginAttempt"},
		outcomeLogs:             []string{"AuditEvent"},
		wrongCredentialResponse: wrongWebAuthnAssertionResponse,
		acceptState:             postVerdictDenialState,
		designComment:           sessionTxPostVerdictDesign + "; " + sessionTxEffectThenErrorDesign,
		provingTest:             "server/http/handlers/TestFinishWebAuthnLogin_SessionTxFaultCostsTheSameAsAFailedAssertion/LogAuditEvent/effect-then-error (response, lockout, slot, audit trail, no session); " + sessionTxPostVerdictDriveTest,
		why:                     sessionTxPostVerdictWhy,
	})
	wrongCredentialRequests["REST POST /auth/webauthn/login/finish"] = wrongWebAuthnAssertionRequest
}
