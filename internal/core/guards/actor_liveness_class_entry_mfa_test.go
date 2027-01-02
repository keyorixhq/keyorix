package guards

// actorLivenessClasses rows for internal/core/mfa.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("mfa.go:ActivateMFA", "no-grant:changes the subject's own second factor")
	registerActorLivenessClass("mfa.go:DisableMFA", "no-grant:changes the subject's own second factor")
	registerActorLivenessClass("mfa.go:RegenerateMFARecoveryCodes", "no-grant:changes the subject's own recovery codes")
}
