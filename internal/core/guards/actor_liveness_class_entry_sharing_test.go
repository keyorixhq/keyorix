package guards

// actorLivenessClasses rows for internal/core/sharing.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("sharing.go:RevokeShare", "restricting:revokes a share")
}
