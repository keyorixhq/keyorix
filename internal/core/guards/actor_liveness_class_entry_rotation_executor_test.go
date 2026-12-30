package guards

// actorLivenessClasses rows for internal/core/rotation_executor.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("rotation_executor.go:RotateSecretOnDemand", "no-grant:rotates a secret value")
	registerActorLivenessClass("rotation_executor.go:SetSecretAutoRotate", "no-grant:changes a secret's rotation schedule")
}
