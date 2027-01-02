package guards

// actorLivenessClasses rows for internal/core/secret_description.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("secret_description.go:SetSecretDescription", "no-grant:edits a description")
}
