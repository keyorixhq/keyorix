package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/http/csrf_wiring.go", rawStorageCalls{"other *ast.AssignStmt": 1}, rawStorageClassInfra,
		"Router construction: the handle is kept as the CSRFKeyStore, whose two methods read and compare-and-set the CSRF key ring in system_metadata; no request input picks the key or the table.")
}
