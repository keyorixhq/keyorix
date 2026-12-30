package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/http/handlers/secret_update_diff.go", rawStorageCalls{"GetSecret": 1}, rawStorageClassRequestPath,
		"updateSecretViaDiff reads the secret after EnforceSecretWritePermission and the route's RequireScopedSecretPermission(secrets.write, id, update). Refusal: TestRawStorageHandleRoutesRefuseOtherProjectCallers.")
}
