// The login-budget slot of POST /auth/webauthn/login/begin and
// /auth/webauthn/passwordless/begin, which entered opCatalog with FAULTOPS-COVERAGE-1
// (#5335). Both handlers reserve a per-IP login slot before the ceremony and KEEP it
// until a Finish delivers a session (#2936), so a Begin that fails after the
// reservation answers an error with the LoginAttempt row still written. Found by
// sweepOpsNoPartialCommit; every row differs in LoginAttempt only. A new file; never a
// shared list.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

const webauthnBeginSlotDesign = "internal/core/webauthn.go BeginWebAuthnLoginHoldingLoginSlot: \"Begin does " +
	"not consume the MFA challenge and writes a ceremony row per call, so a slot handed back here would let " +
	"one valid challenge drive unlimited Begin calls at no budget cost\""

const webauthnBeginSlotProvingTest = "server/http/handlers/TestLoginBudget_WebAuthnBeginKeepsItsSlotUntilDelivered"

const webauthnBeginSlotWhy = "A Begin costs a login-budget slot and keeps it until a Finish delivers a session. A " +
	"Begin that fails after the reservation must stay counted, or an attacker could drive the failing path " +
	"unlimited times for free. The row is a counter that ages out of its window; it carries no credential and " +
	"grants nothing. No ceremony row (WebAuthnSession) is left, so nothing can be finished."

func init() {
	type tuple struct{ op, method string }
	tuples := []tuple{
		{restWebAuthnLoginBeginKey, "CreateWebAuthnSession"},
		{restWebAuthnLoginBeginKey, "GetActiveMFAChallenge"},
		{restWebAuthnLoginBeginKey, "GetUser"},
		{restWebAuthnLoginBeginKey, "ListWebAuthnCredentials"},
		{restWebAuthnPasswordlessBeginKey, "CreateWebAuthnSession"},
	}
	for _, tp := range tuples {
		for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic} {
			registerOracleAByDesign("webauthn_begin_login_budget_slot_"+tp.op+"_"+tp.method+"_"+kind.String(), oracleAByDesignError{
				op: tp.op, method: tp.method, kind: kind, nth: 1,
				tables:        []string{"LoginAttempt"},
				designComment: webauthnBeginSlotDesign,
				provingTest:   webauthnBeginSlotProvingTest,
				why:           webauthnBeginSlotWhy,
			})
		}
	}
}
