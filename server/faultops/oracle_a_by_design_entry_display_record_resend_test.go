// One file per op's row family: the #4963 out-of-band credential display record on the
// two resend routes TEST-TAILS-DEC-2 (#5335) moved from StatusPending to StatusFuzzed.
// oracle_a_by_design_entry_display_record_invitation_test.go lists the routes that reach
// deliverSetupLink and says a route that enters opCatalog gets its row in a new file; this
// is that file for
//
//	REST POST /api/v1/users/{id}/resend-setup-link                       ResendAccountSetupLink
//	REST POST /api/v1/projects/{id}/invitations/{invitationId}/resend    ResendInvitationLink
//
// Both go through provisionSetupLinkThrottled -> deliverSetupLink, the same post-commit
// display record as the two invitation POST routes. Neither creates a row besides the
// setup token, so the diff is {SetupToken} plus the AuditEvent rows written with it.
// New files only; never a shared list. See registry_entries_test.go.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

const (
	displayRecordResendDesign = "internal/core/setup_delivery.go auditCredentialDisplayedOutOfBand and deliverSetupLink " +
		"(#4963): the new setup token commits first (provisionSetupLinkThrottled -> provisionSetupLink); the " +
		"credential.displayed_out_of_band row is written after the commit, and when it is refused the link is withheld " +
		"and ErrCredentialDisplayUnrecorded (with ErrMutationAuditUnavailable) is returned; server/http/handlers/" +
		"audit_unavailable.go sendAuditUnavailable answers it 503 with CredentialDisplayUnrecordedMessage"
	displayRecordResendWhy = "The resend's setup token committed before the display record was refused, so the record " +
		"fails closed (#4963): the link is withheld, the caller is told to issue a new one, and the committed token is " +
		"unusable because only its hash is stored and nobody saw its plaintext. The next resend supersedes it. Rolling " +
		"the token back instead would need the record inside the transaction, which #4963 decided against for this " +
		"path. The AuditEvent rows are the setup_token audits written with the committed token."
	displayRecordResendAccountProvingTest = "internal/core/TestCredentialDisplay_SetupLink_AuditOutageWithholdsLinkAndResendSupersedesIt; " +
		"server/http/handlers/TestSendAuditUnavailable_WithheldCredentialSaysReissue"
	displayRecordResendInvitationProvingTest = "internal/core/TestCredentialDisplay_ProjectInvitation_AuditOutageWithholdsLinkAndResendSupersedesIt; " +
		"server/http/handlers/TestSendAuditUnavailable_WithheldCredentialSaysReissue"
)

// displayRecordResendNth is the ordinal of the credential.displayed_out_of_band write
// among the resend's LogAuditEvent calls, as TestTailsDec2OpsFaultSweep measured it
// (every storage method x nth 1-5 x kind, both routes, 2026-12-11): LogAuditEvent#3
// error and panic, and nothing else on either route.
const displayRecordResendNth = 3

func init() {
	for _, r := range []struct{ slug, op, proving string }{
		{"resend_setup_link", "REST POST /api/v1/users/{id}/resend-setup-link", displayRecordResendAccountProvingTest},
		{"resend_invitation", "REST POST /api/v1/projects/{id}/invitations/{invitationId}/resend", displayRecordResendInvitationProvingTest},
	} {
		for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic} {
			registerOracleAByDesign("display_record_"+r.slug+"_logauditevent_3_"+kind.String(), oracleAByDesignError{
				op: r.op, method: "LogAuditEvent", kind: kind, nth: displayRecordResendNth,
				tables: []string{"SetupToken"}, outcomeLogs: []string{"AuditEvent"},
				judgedUnderIOFaults: true,
				designComment:       displayRecordResendDesign,
				provingTest:         r.proving,
				why:                 displayRecordResendWhy,
			})
		}
	}
}
