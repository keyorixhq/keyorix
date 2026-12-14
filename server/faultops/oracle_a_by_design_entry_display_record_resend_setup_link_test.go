// The #4963 out-of-band credential display record on POST /api/v1/users/{id}/resend-setup-link,
// which entered opCatalog with FAULTOPS-COVERAGE-1 (#5335). The sibling file
// oracle_a_by_design_entry_display_record_invitation_test.go lists the routes that reach
// deliverSetupLink and why this one had no row.
//
// The resend writes setup_token.issued inside the transaction that supersedes the old
// link and stores the new one (LogAuditEvent #1, #2 owed to the transaction), then
// setup_link.delivered (best-effort) and, third, the display record. Found by
// sweepOpsNoPartialCommit over every storage method x call x kind: LogAuditEvent#3 error
// and panic, and nothing else. A new file; never a shared list.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

const resendSetupLinkDisplayRecordNth = 3

func init() {
	for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic} {
		registerOracleAByDesign("display_record_resend_setup_link_logauditevent_3_"+kind.String(), oracleAByDesignError{
			op: restResendSetupLinkKey, method: "LogAuditEvent", kind: kind, nth: resendSetupLinkDisplayRecordNth,
			tables: []string{"SetupToken"}, outcomeLogs: []string{"AuditEvent"},
			designComment: displayRecordDesign,
			provingTest: "internal/core/TestCredentialDisplay_SetupLink_AuditOutageWithholdsLinkAndResendSupersedesIt; " +
				"server/http/handlers/TestSendAuditUnavailable_WithheldCredentialSaysReissue",
			why: "The new setup token committed (superseding the previous one) before the display record was refused, " +
				"so the record fails closed (#4963): the link is withheld, the caller is told to issue a new one, and the " +
				"committed token is unusable because only its hash is stored and nobody saw its plaintext. The next " +
				"resend supersedes it. The AuditEvent rows are the setup_token audits written with the committed state.",
		})
	}
}
