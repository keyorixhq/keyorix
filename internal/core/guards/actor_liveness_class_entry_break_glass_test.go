package guards

// actorLivenessClasses rows for internal/core/break_glass.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("break_glass.go:ActivateBreakGlass", "delegates:activateBreakGlassLocked")
	registerActorLivenessClass("break_glass.go:activateBreakGlassLocked", "delegates:grantBreakGlassTx")
	registerActorLivenessClass("break_glass.go:RevokeBreakGlass", "restricting:ends a break-glass activation and removes its emergency role")
	registerActorLivenessClass("break_glass.go:ReviewBreakGlass", "no-grant:records the after-the-fact review of an activation; grants nothing")
}
