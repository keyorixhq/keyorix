package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/http/handlers/audit_anomaly.go", rawStorageCalls{"passed to core.NewAnomalyDetector": 1}, rawStorageClassRequestPath,
		"ListAnomalyAlerts builds the anomaly detector over the handle behind the global RequirePermission(system.read) route gate. Refusal: TestListAnomalyAlertsRequiresSystemRead, TestRawStorageHandleRoutesRefuseOtherProjectCallers.")
}
