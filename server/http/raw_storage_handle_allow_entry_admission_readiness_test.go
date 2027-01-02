package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/admission_readiness.go", rawStorageCalls{"type-assert interface{DB() *gorm.DB}": 1}, rawStorageClassInfra,
		"Boot-time ADR-142 readiness wiring: takes the DB handle for this replica's presence row and cluster cap; no request caller.")
}
