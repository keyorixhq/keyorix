package http

// Raw storage handle allowlist entry (raw_storage_handle_allowlist_guard_test.go,
// docs/raw-storage-handle-callsites.md). The reason is the last argument.
func init() {
	registerRawStorageHandleAllow("server/http/handlers/crypto_inventory.go", 3, rawStorageClassRequestPath,
		"cryptoInventoryInputs, reached only from the crypto-inventory handler behind the global RequirePermission(audit.read) route gate. Refusal: TestCryptoInventory_OnlyAdminAndAuditorMayRead, TestRawStorageHandleRoutesRefuseOtherProjectCallers.")
}
