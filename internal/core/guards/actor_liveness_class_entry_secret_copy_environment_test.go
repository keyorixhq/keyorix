package guards

// actorLivenessClasses rows for internal/core/secret_copy_environment.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("secret_copy_environment.go:CopyEnvironmentSecrets", "no-grant:CopySecret for every secret of an environment")
}
