package guards

// actorLivenessClasses rows for internal/core/secret_tags.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("secret_tags.go:SetSecretTags", "no-grant:edits tags; tags take no part in authorization")
}
