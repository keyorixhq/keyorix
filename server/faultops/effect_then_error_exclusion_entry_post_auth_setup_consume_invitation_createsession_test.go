// One file per entry; never append to a shared list. See registry_entries_test.go.
package faultops

import "fmt"

func init() {
	// AUDIT-INVENTORY-REPRO-1 item 2: the invitation accept's automatic sign-in inserts
	// its session inside the transaction that writes its invitation.accept_signed_in row
	// (mintAuditedLoginSession), so an effect-then-error insert rolls back with it and
	// the request ends exactly like post_auth_setup_consume_invitation_createsession_1_error
	// (the KindError by-design row): the accept committed, no session, the slot kept.
	// That is neither (d) state (the pre-fault state has no account, the reference run
	// has a session), so the two tables the outcomes differ in are excluded and pinned:
	// no session row added, at most the one charged LoginAttempt slot. SystemMetadata is
	// the third: the reference run's session cookie mints the session-bound CSRF key ring
	// (csrf_hmac_keyring, middleware.LoadCSRFKeyring) and a run with no session never does,
	// so it is pinned unchanged from the pre-fault state. Every other table
	// must still equal the reference run. Proving test:
	// internal/core/TestCompleteInvitationAccept_SignInRowRefused_NoSessionAcceptKept.
	registerEffectThenErrorExclusion("post_auth_setup_consume_invitation_createsession", effectThenErrorExclusion{
		op: setupInvitationOpKey, method: "CreateSession", tables: []string{"LoginAttempt", "Session", "SystemMetadata"},
		acceptState: invitationSignInRolledBack,
	})
}

func invitationSignInRolledBack(before, after dbSnapshot) string {
	if added := multisetMinus(after.Tables["SystemMetadata"].Rows, before.Tables["SystemMetadata"].Rows); len(added) > 0 {
		return fmt.Sprintf("%d system_metadata row(s) written by the rolled-back sign-in", len(added))
	}
	if gone := multisetMinus(before.Tables["SystemMetadata"].Rows, after.Tables["SystemMetadata"].Rows); len(gone) > 0 {
		return fmt.Sprintf("%d system_metadata row(s) of the pre-fault state are gone", len(gone))
	}
	if added := multisetMinus(after.Tables["Session"].Rows, before.Tables["Session"].Rows); len(added) > 0 {
		return fmt.Sprintf("%d session(s) survived the rolled-back sign-in", len(added))
	}
	if gone := multisetMinus(before.Tables["Session"].Rows, after.Tables["Session"].Rows); len(gone) > 0 {
		return fmt.Sprintf("%d session(s) of the pre-fault state are gone", len(gone))
	}
	if gone := multisetMinus(before.Tables["LoginAttempt"].Rows, after.Tables["LoginAttempt"].Rows); len(gone) > 0 {
		return fmt.Sprintf("%d login attempt(s) of the pre-fault state are gone", len(gone))
	}
	if n := len(multisetMinus(after.Tables["LoginAttempt"].Rows, before.Tables["LoginAttempt"].Rows)); n > 1 {
		return fmt.Sprintf("%d login attempts recorded, at most the one charged slot is expected", n)
	}
	return ""
}
