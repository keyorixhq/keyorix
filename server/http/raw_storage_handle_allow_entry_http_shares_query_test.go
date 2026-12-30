package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/http/handlers/shares_query.go", rawStorageCalls{"GetSecretsByIDs": 1}, rawStorageClassRequestPath,
		"secretsProjectIDs resolves share rows' projects for the per-project MFA check, behind RequirePermission(secrets.read) on /shares and /groups/{id}/shares; it can only refuse. Refusal: TestRawStorageHandleRoutesRefuseOtherProjectCallers.")
}
