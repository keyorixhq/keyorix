package guards

// actorLivenessClasses rows for internal/core/secret_move.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("secret_move.go:MoveSecret", "no-grant:moves a secret between folders the actor writes; grants no role, share, ACL or ownership")
}
