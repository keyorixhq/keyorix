package guards

// actorLivenessClasses rows for internal/core/secret_ownership.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("secret_ownership.go:TransferSecretOwnership", "delegates:transferOwnership")
}
