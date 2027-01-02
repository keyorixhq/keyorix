package guards

// actorLivenessClasses rows for internal/core/connect.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("connect.go:ReadFederatedSecret", "no-grant:a read")
}
