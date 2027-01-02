package guards

// actorLivenessClasses rows for internal/core/secrets.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("secrets.go:UpdateSecretWithPermissionCheck", "no-grant:edits a secret's value or fields")
	registerActorLivenessClass("secrets.go:DeleteSecretWithPermissionCheck", "restricting:deletes a secret")
}
