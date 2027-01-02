package guards

// actorLivenessClasses rows for internal/core/bulk_rotate.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("bulk_rotate.go:BulkRotateSecrets", "no-grant:rotates secret values; nobody's roles, shares, ACLs or ownership change")
}
