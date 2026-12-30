package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/wire_connect.go", rawStorageCalls{"passed to resolveConnectorOwnership": 1, "passed to warnConnectConfigDrift": 1}, rawStorageClassInfra,
		"Boot-time wiring: resolveConnectorOwnership and warnConnectConfigDrift read config-owned rows once at startup; no request caller.")
}
