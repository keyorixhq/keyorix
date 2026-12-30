package guards

// actorLivenessClasses rows for internal/core/secret_dependencies.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("secret_dependencies.go:AddSecretDependency", "no-grant:records a dependency between two secrets")
	registerActorLivenessClass("secret_dependencies.go:RemoveSecretDependency", "no-grant:removes a dependency between two secrets")
}
