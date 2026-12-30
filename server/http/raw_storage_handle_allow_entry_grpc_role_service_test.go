package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/grpc/services/role_service.go", rawStorageCalls{"ListPermissions": 1}, rawStorageClassRequestPath,
		"resolvePermissionIDs, reached from CreateRole/UpdateRole after authorizeGlobalMutation(roles.read, roles.write), and each permission is re-checked with core.Authorize. Refusal: TestRoleService_CreateRole_PermissionDenied, TestRoleService_CreateRole_RolesWriteHolderCannotBundleSystemWrite.")
}
