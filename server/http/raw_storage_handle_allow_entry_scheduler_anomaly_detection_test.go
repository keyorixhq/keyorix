package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/scheduler_anomaly_detection.go", rawStorageCalls{"passed to core.NewAnomalyDetector": 1, "passed to lockedRun": 1}, rawStorageClassInfra,
		"Background scheduler: lockedRun over the handle and the anomaly detector it drives; no request caller.")
}
