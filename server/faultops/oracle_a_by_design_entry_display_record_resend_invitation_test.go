// The #4963 out-of-band credential display record on POST
// /api/v1/projects/{id}/invitations/{invitationId}/resend, which entered opCatalog with
// FAULTOPS-COVERAGE-1 (#5335). Same path and same row shape as
// oracle_a_by_design_entry_display_record_resend_setup_link_test.go: LogAuditEvent #1 and
// #2 are inside the transaction, #3 is the display record. Found by
// sweepOpsNoPartialCommit over every storage method x call x kind: LogAuditEvent#3 error
// and panic, and nothing else. A new file; never a shared list.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

func init() {
	for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic} {
		registerOracleAByDesign("display_record_resend_invitation_logauditevent_3_"+kind.String(), oracleAByDesignError{
			op: restResendInvitationKey, method: "LogAuditEvent", kind: kind, nth: resendSetupLinkDisplayRecordNth,
			tables: []string{"SetupToken"}, outcomeLogs: []string{"AuditEvent"},
			designComment: displayRecordDesign,
			provingTest:   displayRecordProjectProvingTest,
			why: "The new accept token committed (superseding the previous one) before the display record was refused, " +
				"so the record fails closed (#4963): the link is withheld, the caller is told to issue a new one, and the " +
				"committed token is unusable because only its hash is stored and nobody saw its plaintext. The next " +
				"resend supersedes it. The invitation row itself is unchanged by a resend.",
		})
	}
}
