package guards

// actorLivenessClasses rows for internal/core/secret_bulk_rename.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("secret_bulk_rename.go:BulkRenameSecrets", "no-grant:renames secrets")
}
