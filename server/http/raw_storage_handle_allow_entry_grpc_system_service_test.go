package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/grpc/services/system_service.go", rawStorageCalls{"HealthCheck": 1}, rawStorageClassRequestPath,
		"dbLatencyMs (storage HealthCheck) in GetMetrics after authorizeGlobal(system.read); returns a latency number, no tenant data. Refusal: TestGetMetrics_PermissionDenied_S21b.")
}
