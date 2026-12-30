package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/http/handlers/rbac.go", rawStorageCalls{"GetRoleByNameFolded": 1, "GetRole": 1, "GetPermission": 1}, rawStorageClassRequestPath,
		"GetRoleByName, UpdateRole and GetPermission behind the global /roles and /permissions gates (roles.read, roles.write). Refusal: TestRawStorageHandleRoutesRefuseOtherProjectCallers, the zero-grant and write walks.")
}
