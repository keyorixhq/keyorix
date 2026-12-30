package guards

// actorLivenessClasses rows for internal/core/secret_copy.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("secret_copy.go:CopySecret", "no-grant:copies a value the actor can read into a scope the actor writes; grants no role, share, ACL or ownership to anyone else")
}
