package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/http/handlers/catalog.go", rawStorageCalls{"GetProject": 1}, rawStorageClassRequestPath,
		"CreateProjectEnvironment checks the project exists, behind RequireScopedPermission(secrets.write, projectScope). Refusal: TestRawStorageHandleRoutesRefuseOtherProjectCallers.")
}
