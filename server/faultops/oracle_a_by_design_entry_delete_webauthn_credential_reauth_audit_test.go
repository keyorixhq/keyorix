// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import (
	"context"
	"fmt"
	"net/http"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

// DELETE /api/v1/auth/webauthn/credentials/{id} re-authenticates with the account
// password through requireReauth, exactly like register/finish (see
// oracle_a_by_design_entry_post_auth_webauthn_register_finish_reauth_audit_test.go,
// #5209): its mfa.reauth_verified row is written fail closed (#4718), and LogAuditEvent#1
// is that row. When it does not persist the password matched but the delete is refused
// like a wrong password: the passkey stays, and only the kept LoginAttempt slot and the
// mfa.error row differ. Found by the FAULTOPS-COVERAGE-1 sweep; error, panic and
// effect-then-error all differ in [LoginAttempt AuditEvent].
const deleteWebAuthnCredentialOpKey = restWebAuthnCredentialDeleteKey

const wrongDeleteWebAuthnCredentialPasswordResponse = "HTTP 400: {\"code\":400,\"error\":\"Error\",\"message\":\"invalid code or password\",\"success\":false}\n"

func init() {
	for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic, faultstorage.KindEffectThenError} {
		registerOracleAByDesign("delete_webauthn_credential_reauth_audit_"+kind.String(), oracleAByDesignError{
			op: deleteWebAuthnCredentialOpKey, method: "LogAuditEvent", kind: kind, nth: 1,
			tables: []string{"LoginAttempt"}, outcomeLogs: []string{"AuditEvent"},
			wrongCredentialResponse: wrongDeleteWebAuthnCredentialPasswordResponse,
			designComment:           webauthnRegisterReauthAuditDesign,
			provingTest:             webauthnRegisterReauthAuditProvingTest,
			why: "The password matched but its mfa.reauth_verified row was not recorded, so the passkey " +
				"removal is refused and costs exactly what a wrong password costs: the same 400, the " +
				"LoginAttempt slot kept, the lockout counted. Answering or charging it differently would tell " +
				"an attacker the password was right. The AuditEvent is mfa.error (plus the reauth row itself " +
				"when its commit landed unacknowledged). The passkey, the WebAuthn flag and the sessions are " +
				"untouched, and the same request completes on retry.",
		})
	}
	wrongCredentialRequests[deleteWebAuthnCredentialOpKey] = func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
		st, body, err := httpJSON(ctx, w, http.MethodDelete,
			fmt.Sprintf("/api/v1/auth/webauthn/credentials/%d", state.(uint)),
			map[string]any{"password": faultAdminPassword + "-wrong"})
		if err != nil {
			return opResult{}, err
		}
		return httpResult(st, body), nil
	}
}
