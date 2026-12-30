package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("internal/encryptionops/audit_transition.go", rawStorageCalls{"type-assert io.Closer": 1}, rawStorageClassInfra,
		"CLI key-change path (auditKeyChange.close): type-asserts the handle to io.Closer to close the database it opened; no request, no tenant data read.")
}
