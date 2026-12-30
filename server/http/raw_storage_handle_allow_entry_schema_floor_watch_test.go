package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/schema_floor_watch.go", rawStorageCalls{"type-assert interface{DB() *gorm.DB}": 1, "passed to log.Printf": 1}, rawStorageClassInfra,
		"Boot/background schema-floor watcher: takes the DB handle and logs the storage type; no request caller.")
}
