package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/middleware/auth.go", rawStorageCalls{"GetSecret": 3, "GetEnvironment": 1, "GetSecretIncludingDeleted": 1, "GetShareRecord": 1, "GetRotationPolicy": 1}, rawStorageClassRequestPath,
		"Scope resolvers of the authorization middleware (secret/environment/share/rotation-policy -> project): the authorizer's own input, read before the decision; resolution errors go through handleScopeResolutionError. Owned by OPT-READPATH-2: classified here, not changed.")
}
