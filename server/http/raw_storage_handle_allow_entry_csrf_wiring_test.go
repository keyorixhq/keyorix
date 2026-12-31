package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/http/csrf_wiring.go", rawStorageCalls{"other *ast.AssignStmt": 1}, rawStorageClassInfra,
		"Boot wiring of the session-bound CSRF protection: the handle is stored as middleware.CSRFKeyStore, whose interface is only GetSystemMetadata and CompareAndSetSystemMetadata on the one CSRF key ring row in system_metadata. No user, secret or project data is reachable through it, and it runs once in NewRouter, not per request. No core method exposes system_metadata; adding one would only move the handle.")
}
