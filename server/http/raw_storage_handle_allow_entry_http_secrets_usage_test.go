package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/http/handlers/secrets_usage.go", rawStorageCalls{"GetSecretsByIDs": 1}, rawStorageClassRequestPath,
		"refuseUsageRowsMFA resolves the report rows' projects for the per-project MFA check, behind RequireScopedPermission(secrets.read, ScopeFromQuery); it can only refuse. Refusal: TestRawStorageHandleRoutesRefuseOtherProjectCallers.")
}
