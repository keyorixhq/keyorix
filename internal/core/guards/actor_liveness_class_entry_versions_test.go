package guards

// actorLivenessClasses rows for internal/core/versions.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("versions.go:GetSecretForRead", "no-grant:a read")
	registerActorLivenessClass("versions.go:RollbackSecret", "no-grant:restores an earlier value of a secret")
}
