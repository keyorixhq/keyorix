package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/grpc/services/secret_service.go", rawStorageCalls{"GetSecret": 1}, rawStorageClassRequestPath,
		"The scope-resolution read inside the authorizer authorizeSecretScoped itself (secret -> project/environment), followed by AuthorizeSecretPrincipalForSecret. Refusal: TestSecretService_PerSecretOps_ScopedToOtherProjectDenied, TestEveryGRPCMethodRejectsLowPrivilegeCaller.")
}
