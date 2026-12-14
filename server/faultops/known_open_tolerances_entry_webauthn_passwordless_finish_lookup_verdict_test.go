// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	// FAULTOPS-COVERAGE-2 (#5335). REST POST /auth/webauthn/passwordless/finish answers a storage
	// fault on its user or permission lookup with the same 401 a failed assertion gets, by design
	// (server/http/handlers/webauthn.go FinishWebAuthnPasswordlessLogin: "the response stays the
	// one a failed assertion gets", AUTH-AUDIT-1 #2746; a 503 would tell an unauthenticated caller
	// that the handle named a real account). The KindError and KindPanic tuples are reviewed rows
	// in oracle_a_by_design_entry_webauthn_ceremonies_slot_test.go; oracle (h) consults them only
	// for the exact fault kind, so the effect-then-error tuples of the same two lookups have no
	// row to find (verdictAnswerByDesign cannot match KindEffectThenError, although its doc says
	// effect-then-error is "judged like KindError"). Tolerated here, pinned to the two methods,
	// until the coordinator decides whether (h) should honour the KindError row for the
	// effect-then-error case (issue text in the session report, "Needs coordinator"). The diff is
	// not narrowed by tables: the finding is the status, and oracles (a) and (d) still judge
	// the state of these same runs.
	for _, method := range []string{"GetUser", "GetUserPermissions"} {
		registerKnownOpenTolerance("webauthn_passwordless_finish_lookup_verdict_"+method, knownOpenTolerance{
			op: "REST POST /auth/webauthn/passwordless/finish", method: method,
			kind: faultstorage.KindEffectThenError, nth: 1, oracle: "h",
			issue: "#5335", expires: "2027-01-31",
			findingDoc: "oracle (h) cannot excuse an effect-then-error tuple of a by-design 401 lookup row " +
				"(lookup_verdict_status_oracle_test.go verdictAnswerByDesign matches e.kind == in.kind)",
		})
	}
}
