package guards

// actorLivenessClasses rows for internal/core/secret_reassign_owner.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("secret_reassign_owner.go:ReassignOwnedSecrets", "delegates:transferOwnership")
}
