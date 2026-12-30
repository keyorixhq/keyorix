package guards

// actorLivenessClasses rows for internal/core/membership_lifecycle.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("membership_lifecycle.go:InviteMember", "delegates:inviteMemberWithMode")
	registerActorLivenessClass("membership_lifecycle.go:inviteMemberWithMode", "delegates:addProjectMember")
	registerActorLivenessClass("membership_lifecycle.go:TransitionMembership", "delegates:addProjectMember")
}
