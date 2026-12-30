package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/grpc/services/audit_service.go", rawStorageCalls{"GetMachineIdentity": 1, "GetUser": 1, "GetAuditLogs": 2}, rawStorageClassRequestPath,
		"StreamAuditLogs drain and latestAuditID run after authorizeGlobal(audit.read); reauthorizeAuditStream reads account state to re-check the caller mid-stream. Refusal: TestAuditService_StreamAuditLogs_PermissionDenied, TestReauthorizeAuditStream_PermissionDeniedNoGrant, TestEveryGRPCMethodRejectsLowPrivilegeCaller.")
}
