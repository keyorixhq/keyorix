package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/http/handlers/audit_export_csv.go", rawStorageCalls{"GetAuditLogs": 1}, rawStorageClassRequestPath,
		"CSV audit export behind the global RequirePermission(system.read) route gate. Refusal: TestAuditExportRequiresSystemRead, TestRawStorageHandleRoutesRefuseOtherProjectCallers.")
}
