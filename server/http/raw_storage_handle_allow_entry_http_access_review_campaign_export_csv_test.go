package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/http/handlers/access_review_campaign_export_csv.go", rawStorageCalls{"GetUser": 1}, rawStorageClassRequestPath,
		"GetUser for decider names in a campaign the core already loaded scoped to the route's project; route gate RequireScopedPermission(roles.read, projectScope). Refusal: TestRawStorageHandleRoutesRefuseOtherProjectCallers.")
}
