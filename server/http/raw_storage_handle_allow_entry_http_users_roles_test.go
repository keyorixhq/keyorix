package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/http/handlers/users_roles.go", rawStorageCalls{"ListRoles": 1}, rawStorageClassRequestPath,
		"UpdateUserRoles validates the requested role ids, behind the global RequirePermission(roles.assign) route gate. Refusal: TestUpdateUserRolesRequiresRolesAssign, TestRawStorageHandleRoutesRefuseOtherProjectCallers.")
}
