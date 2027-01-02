package core

func init() {
	const why = "role lookup by email with no HTTP or gRPC route: only in-process callers that already hold core (local CLI, tests), none of them unauthenticated"
	for _, fn := range []string{
		"AssignUserRoleScoped",
		"RemoveUserRoleScoped",
		"ListUserRolesByEmail",
		"HasPermissionByEmail",
		"ListUserPermissionsByEmail",
	} {
		registerPreProofIdentityEntryPoint("rbac.go:"+fn, preProofIdentityRow{class: identityAfterProof, why: why})
	}
}
