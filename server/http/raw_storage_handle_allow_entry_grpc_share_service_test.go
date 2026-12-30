package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/grpc/services/share_service.go", rawStorageCalls{"GetSecretsByIDs": 1, "GetShareRecord": 1, "GetSecret": 1}, rawStorageClassRequestPath,
		"authorizeShareScoped scope-resolution reads (share -> secret -> project) before AuthorizePrincipal, and shareProjectIDs in ListUserShares after authorizeGlobal(secrets.read), used only for the per-project MFA check. Refusal: TestShareService_ShareSecret_ScopedToOtherProjectDenied, TestShareService_ListUserShares_DeniesGlobalScopeMFABypass.")
}
