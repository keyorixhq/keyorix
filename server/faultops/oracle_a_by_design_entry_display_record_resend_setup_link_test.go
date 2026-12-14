// One file per op's row family; never a shared list. See registry_entries_test.go.
//
// FAULTOPS-COVERAGE-2 (#5335): REST POST /api/v1/users/{id}/resend-setup-link reaches
// deliverSetupLink through provisionSetupLinkThrottled, the same #4963 out-of-band credential
// display record as the two invitation routes (oracle_a_by_design_entry_display_record_invitation_test.go).
// The sweep over every storage method x call 1..5 x kind found LogAuditEvent#3 error and
// panic and nothing else: #1 and #2 are written inside the token transaction, #3 is the display
// record. The token commits, the record is refused, and the link is withheld.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic} {
		registerOracleAByDesign("display_record_resend_setup_link_logauditevent_3_"+kind.String(), oracleAByDesignError{
			op: restResendSetupLinkKey, method: "LogAuditEvent", kind: kind, nth: 3,
			tables: []string{"SetupToken"}, outcomeLogs: []string{"AuditEvent"},
			judgedUnderIOFaults: true,
			designComment:       displayRecordDesign,
			provingTest:         displayRecordProjectProvingTest,
			why: "The setup token committed before the display record was refused, so the record fails closed (#4963): " +
				"the link is withheld and the caller is told to issue a new one. The committed token is unusable because " +
				"only its hash is stored and nobody saw its plaintext; the next resend supersedes it. The AuditEvent rows " +
				"are the setup_token audits written with the committed state.",
		})
	}
}
