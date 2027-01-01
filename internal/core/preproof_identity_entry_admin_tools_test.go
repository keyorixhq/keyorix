package core

func init() {
	registerPreProofIdentityEntryPoint("mfa_reset_target.go:ResolveMFAResetTarget", preProofIdentityRow{
		class: identityAfterProof,
		why:   "resolves the target of the operator's reset-mfa command (server/admin), run on the host with database access; no network caller reaches it",
	})
	registerPreProofIdentityEntryPoint("migrate_user_to_machine.go:MigrateUserToMachine", preProofIdentityRow{
		class: identityAfterProof,
		why:   "admin migration of a user to a machine identity (handlers/machine_identities.go) behind an authenticated admin session",
	})
}
