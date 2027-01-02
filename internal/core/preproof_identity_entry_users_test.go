package core

func init() {
	const adminRead = "admin lookup behind the users.read route permission (handlers/users_crud.go); a caller with users.read can already list every account and its state"
	const adminWrite = "uniqueness check in an admin create or update behind users.write; the caller is authenticated and can already list every account"
	registerPreProofIdentityEntryPoint("users.go:GetUserByEmail", preProofIdentityRow{class: identityAfterProof, why: adminRead})
	registerPreProofIdentityEntryPoint("users.go:GetUserByUsername", preProofIdentityRow{class: identityAfterProof, why: adminRead})
	registerPreProofIdentityEntryPoint("users.go:GetUserByExternalID", preProofIdentityRow{class: identityAfterProof, why: adminRead})
	registerPreProofIdentityEntryPoint("users.go:buildUserForCreate", preProofIdentityRow{class: identityAfterProof, why: adminWrite})
	registerPreProofIdentityEntryPoint("users.go:UpdateUser", preProofIdentityRow{class: identityAfterProof, why: adminWrite})
}
