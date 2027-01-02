package guards

// actorLivenessClasses rows for internal/core/setup_consume.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("setup_consume.go:completeInvitationAccept", "delegates:createUser,applyInvitationGrants")
}
