// One file per op's row family: the #4963 out-of-band credential display record
// (KFZ-2026-209) on the two invitation routes FuzzStorageFaultOperations and
// FuzzIOFaultOperations drive. New files only; never a shared list. See
// registry_entries_test.go.
//
// Route list (derived from the code, 2026-12-04): auditCredentialDisplayedOutOfBand's
// post-commit path has two call sites, deliverSetupLink and
// CreateUserWithOneTimePassword (internal/core/setup_delivery.go; the other two
// writers, ReissueOneTimePassword and ApproveMFAReset, use the in-transaction
// auditCredentialDisplayedOutOfBandOn and roll back). deliverSetupLink is reached
// from provisionSetupLink (CreateUserWithSetupLink, and through
// provisionSetupLinkThrottled ResendAccountSetupLink, ResendInvitationLink and the
// detached RequestPasswordReset) and from provisionInvitationSetupLink
// (InviteToProjectWithLink, InviteGlobalWithLink). The transports that call those:
//
//	REST POST /api/v1/projects/{id}/invitations   InviteToProjectWithLink  opCatalog: fuzzed -> row below
//	REST POST /api/v1/invitations                 InviteGlobalWithLink     opCatalog: fuzzed -> row below
//	REST POST /api/v1/users/ (setup_link | one_time_password)  and
//	GRPC UserService.CreateUser (setup_link | one_time_password)
//	                                              CreateUserWith{SetupLink,OneTimePassword}
//	                                              opCatalog drives only the password mode: not reached
//	REST POST /api/v1/users/{id}/resend-setup-link               StatusPending: not fuzzed
//	REST POST /api/v1/projects/{id}/invitations/{invitationId}/resend  StatusPending: not fuzzed
//	REST POST /auth/password-reset                RequestPasswordReset: the provision runs
//	                                              detached and its error is discarded, so the
//	                                              route never reports this error: no oracle (a) case
//
// A row for an op the fuzzers do not drive would fail TestOracleAByDesign_RowsAreLoadBearing
// (its case cannot be driven), so the rows stop at the two fuzzed routes. When one of
// the other routes enters opCatalog, its row goes in a new file like this one.
package faultops

import "github.com/keyorixhq/keyorix/internal/faultstorage"

const (
	displayRecordDesign = "internal/core/setup_delivery.go auditCredentialDisplayedOutOfBand and deliverSetupLink " +
		"(#4963): the invitation and its setup token commit in one transaction " +
		"(provisionInvitationSetupLink/createInvitationWithSetupTokenAtomically, internal/core/invitations.go); the " +
		"credential.displayed_out_of_band row is written after the commit, and when it is refused the link is withheld " +
		"and ErrCredentialDisplayUnrecorded (with ErrMutationAuditUnavailable) is returned; server/http/handlers/" +
		"audit_unavailable.go sendAuditUnavailable answers it 503 with CredentialDisplayUnrecordedMessage"
	displayRecordWhy = "The invitation and its setup token committed before the display record was refused, so the " +
		"record fails closed (#4963): the link is withheld, the caller is told to issue a new one, and the committed " +
		"token is unusable because only its hash is stored and nobody saw its plaintext. The next link for the " +
		"address (a resend, or a new global invite) supersedes it. Rolling the invitation back instead would need the " +
		"record inside the transaction, which #4963 decided against for this path. The AuditEvent rows are the " +
		"invitation.created and setup_token audits written with the committed state."
	displayRecordProjectProvingTest = "internal/core/TestCredentialDisplay_ProjectInvitation_AuditOutageWithholdsLinkAndResendSupersedesIt; " +
		"server/http/handlers/TestSendAuditUnavailable_WithheldCredentialSaysReissue"
	displayRecordGlobalProvingTest = "internal/core/TestCredentialDisplay_GlobalInvitation_AuditOutageWithholdsLinkAndReinviteSupersedesIt; " +
		"server/http/handlers/TestSendAuditUnavailable_WithheldCredentialSaysReissue"
)

// displayRecordNth is the ordinal of the credential.displayed_out_of_band write among
// the op's LogAuditEvent calls on both routes: #1 and #2 are written inside the
// invitation+token transaction, #3 is setup_link.delivered (best-effort), #4 is the
// display record (FuzzIOFaultOperations attributes the lost COMMIT of 44410943c528696c
// to it).
const displayRecordNth = 4

// The kinds are the ones TestOpFaultSweep found (every storage method x nth 1-5 x
// kind, both routes, 2026-12-04): LogAuditEvent#4 error and panic, and nothing else
// (a panic in the audit write is recovered there, so the record is refused the same
// way). Effect-then-error on it writes the record and is oracle (d)'s, not flagged.
func init() {
	for _, r := range []struct{ slug, op, proving string }{
		{"project_invitation", "REST POST /api/v1/projects/{id}/invitations", displayRecordProjectProvingTest},
		{"global_invitation", "REST POST /api/v1/invitations", displayRecordGlobalProvingTest},
	} {
		for _, kind := range []faultstorage.FaultKind{faultstorage.KindError, faultstorage.KindPanic} {
			registerOracleAByDesign("display_record_"+r.slug+"_logauditevent_4_"+kind.String(), oracleAByDesignError{
				op: r.op, method: "LogAuditEvent", kind: kind, nth: displayRecordNth,
				tables: []string{"ProjectInvitation", "SetupToken"}, outcomeLogs: []string{"AuditEvent"},
				judgedUnderIOFaults: true,
				designComment:       displayRecordDesign,
				provingTest:         r.proving,
				why:                 displayRecordWhy,
			})
		}
	}
}
