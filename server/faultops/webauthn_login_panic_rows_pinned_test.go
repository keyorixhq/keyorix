package faultops

// webauthn_login_panic_rows_pinned_test.go — the three panic rows of passkey login
// finish (CreateSession, GetUserRoles, GetUserPermissions) pin the decided outcome
// themselves (#6267 item 4). They used to accept any response and any
// LoginAttempt/AuditEvent diff, with the comment that faultops had no
// wrong-assertion request; wrongWebAuthnAssertionRequest now exists. Each case
// drives the real tuple, checks the oracle accepts it, then replaces it with the
// pre-#3277/#3267 shape (the Recovery 500, no auth.login_error row) and requires a
// finding for each half on its own. It does not judge the error-kind rows.

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
)

const recoveryPanicResponse = "HTTP 500: {\"code\":500,\"error\":\"Internal Server Error\",\"success\":false}\n"

// passkeyIdentityUnavailableResponse is the decided answer to a passkey login
// whose post-verdict identity read failed (writeStorageUnavailable), pinned on
// its panic rows as decidedResponse.
const passkeyIdentityUnavailableResponse = "HTTP 503: {\"code\":503,\"error\":\"storage_unavailable\",\"message\":\"storage temporarily unavailable, please retry\",\"success\":false}\n"

func TestWebAuthnLoginPanicRows_RefuseTheUnauditedRecoveryShape(t *testing.T) {
	for _, method := range []string{"CreateSession", "GetUserRoles", "GetUserPermissions"} {
		t.Run(method, func(t *testing.T) {
			in, outcome, reason := driveFaultCase(t, "REST POST /auth/webauthn/login/finish", method, 1, faultstorage.KindPanic)
			if outcome != driveObserved {
				t.Fatalf("could not drive the tuple (%s: %s): a pin that cannot run proves nothing", outcome, reason)
			}
			if f := oracleFindingsWithout(t, in, func() func() { return func() {} }); len(f) > 0 {
				t.Fatalf("the oracle reports the real run: %v", f)
			}
			unaudited := in
			unaudited.after = withTable(in.after, "AuditEvent", in.before.Tables["AuditEvent"])
			if f := oracleFindingsWithout(t, unaudited, func() func() { return func() {} }); len(f) == 0 {
				t.Errorf("the oracle ACCEPTED a refused passkey login with no auth.login_error row (diff %v)",
					diffTables(unaudited.before, unaudited.after))
			}
			// Every row, the identity reads included (LOGIN-PANIC-TAILS-1): a
			// 500 tells the caller the assertion verified, even with the audit
			// row written. The identity reads answer the decided 503
			// storage_unavailable, the session insert a failed assertion's 401.
			recovered := in
			recovered.result.Detail = recoveryPanicResponse
			if f := oracleFindingsWithout(t, recovered, func() func() { return func() {} }); len(f) == 0 {
				t.Errorf("the oracle ACCEPTED a 500 for a post-verdict %s panic; the real run answered %q",
					method, in.result.Detail)
			}
		})
	}
}
