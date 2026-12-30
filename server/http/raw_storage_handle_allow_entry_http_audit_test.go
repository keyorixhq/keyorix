package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/http/handlers/audit.go", rawStorageCalls{"GetAuditLogs": 1}, rawStorageClassRequestPath,
		"ExportAuditLogs reads audit rows behind the global RequirePermission(system.read) route gate (and audit.read on the group). Refusal: TestAuditExportRequiresSystemRead, TestRawStorageHandleRoutesRefuseOtherProjectCallers.")
}
