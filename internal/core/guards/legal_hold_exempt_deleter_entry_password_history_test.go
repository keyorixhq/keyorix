// One file per entry; never append to a shared list. See registry_entries_test.go.
package guards

// The three PrunePasswordHistory callers trim one user's stored password hashes
// to the configured reuse depth as part of a password change or set, or drop
// the history of an account the same request just created and is undoing. They
// are not retention jobs: the hashes are credential material kept only to
// refuse reuse, and a legal hold does not freeze password changes. The change
// itself is what is audited.
func init() {
	registerLegalHoldExemptDeleter("applyNewPassword", legalHoldExemptDeleter{
		reason: "password change: trims the user's password-history hashes to passwordPolicy.HistoryCount " +
			"(internal/core/account.go, besteffort after the change committed); not a retention job.",
	})
	registerLegalHoldExemptDeleter("afterSetupGrant", legalHoldExemptDeleter{
		reason: "setup-link password set (the post-commit step of completePasswordSetup): same history trim as " +
			"applyNewPassword (internal/core/setup_consume.go); not a retention job.",
	})
	registerLegalHoldExemptDeleter("removeInvitationAcceptAccount", legalHoldExemptDeleter{
		reason: "undoes the account a failed invitation accept created in the same request, with its " +
			"password history (internal/core/setup_consume.go); a compensating delete, not a retention job.",
	})
}
