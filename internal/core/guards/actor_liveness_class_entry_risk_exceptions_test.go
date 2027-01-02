package guards

// actorLivenessClasses rows for internal/core/risk_exceptions.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("risk_exceptions.go:RevokeRiskException", "restricting:revokes an accepted risk exception")
}
