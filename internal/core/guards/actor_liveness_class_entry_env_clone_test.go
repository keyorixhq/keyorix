package guards

// actorLivenessClasses rows for internal/core/env_clone.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("env_clone.go:CloneEnvironment", "no-grant:copies secret values into an environment the actor already writes; grants no role, share, ACL or ownership")
}
