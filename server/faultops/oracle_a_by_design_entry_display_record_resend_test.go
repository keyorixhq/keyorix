// One file per op's row family: the #4963 out-of-band credential display record
// (KFZ-2026-209) on the two resend routes zz_account_lifecycle_ops_catalog_test.go
// registers (GUARD-ENFORCE-TAILS-2 item 4, #5335). The route list and the design are in
// oracle_a_by_design_entry_display_record_invitation_test.go, which says a route that
// enters opCatalog gets its row in a new file like this one. New files only; never a
// shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

const (
	displayRecordResendDesign = "internal/core/setup_delivery.go auditCredentialDisplayedOutOfBand and deliverSetupLink " +
		"(#4963): provisionSetupLink commits the superseding setup token (IssueSetupToken) and only then " +
		"deliverSetupLink writes the credential.displayed_out_of_band row; when it is refused the link is withheld and " +
		"ErrCredentialDisplayUnrecorded (with ErrMutationAuditUnavailable) is returned; server/http/handlers/" +
		"audit_unavailable.go sendAuditUnavailable answers it 503 with CredentialDisplayUnrecordedMessage"
	displayRecordResendWhy = "The superseding setup token committed before the display record was refused, so the " +
		"record fails closed (#4963): the link is withheld, the caller is told to issue a new one, and the committed " +
		"token is unusable because only its hash is stored and nobody saw its plaintext. The next resend supersedes it. " +
		"Rolling the token back instead would need the record inside the token's transaction, which #4963 decided " +
		"against for this path. The AuditEvent rows are the setup_token audits written with the committed state."
	displayRecordResendProvingTest = "internal/core/TestCredentialDisplay_ResendInvitation_AuditOutageWithholdsLinkAndNextResendSupersedesIt; " +
		"internal/core/TestCredentialDisplay_ResendAccountSetupLink_AuditOutageWithholdsLinkAndNextResendSupersedesIt; " +
		"server/http/handlers/TestSendAuditUnavailable_WithheldCredentialSaysReissue"
)

// displayRecordResendNth is the ordinal of the credential.displayed_out_of_band write
// among the resend ops' LogAuditEvent calls (FuzzIOFaultOperations attributes the lost
// COMMIT of 4e3953b1b270c7fa to it).
const displayRecordResendNth = 3

func init() {
	for _, r := range []struct{ slug, op string }{
		{"invitation_resend", "REST POST /api/v1/projects/{id}/invitations/{invitationId}/resend"},
		{"setup_link_resend", "REST POST /api/v1/users/{id}/resend-setup-link"},
	} {
		for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic} {
			registerOracleAByDesign("display_record_"+r.slug+"_logauditevent_3_"+kind.String(), oracleAByDesignError{
				op: r.op, method: "LogAuditEvent", kind: kind, nth: displayRecordResendNth,
				tables: []string{"SetupToken"}, outcomeLogs: []string{"AuditEvent"},
				judgedUnderIOFaults: true,
				designComment:       displayRecordResendDesign,
				provingTest:         displayRecordResendProvingTest,
				why:                 displayRecordResendWhy,
			})
		}
	}
}
