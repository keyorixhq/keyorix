package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/shutdown.go", rawStorageCalls{"passed to closeStorageWithin": 1}, rawStorageClassInfra,
		"closeStorageOnShutdown closes the handle at process exit; no request caller.")
}
