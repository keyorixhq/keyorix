package guards

// actorLivenessClasses rows for internal/core/secret_render.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("secret_render.go:RenderSecretTemplate", "no-grant:a read")
}
