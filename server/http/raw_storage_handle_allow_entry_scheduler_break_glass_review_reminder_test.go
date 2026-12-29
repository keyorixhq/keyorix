package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/scheduler_break_glass_review_reminder.go", 1, rawStorageClassInfra,
		"Background scheduler: lockedRun leader lock over the handle; no request caller.")
}
