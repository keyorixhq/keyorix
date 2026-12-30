package guards

// actorLivenessClasses rows for internal/core/invitations.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("invitations.go:applyInvitationGrants", "delegates:AssignUserRole")
	registerActorLivenessClass("invitations.go:ApproveAccessRequestWithExpiry", "delegates:approveAccessRequestWithExpiryLocked")
	registerActorLivenessClass("invitations.go:approveAccessRequestWithExpiryLocked", "delegates:finalizeAccessRequestApproval")
	registerActorLivenessClass("invitations.go:InviteToProjectWithLink", "post-commit-checked:the invitation grants nothing until it is accepted; the accept (completeInvitationAccept) re-checks the inviter and grants through the fenced createUser/assignUserRole")
	registerActorLivenessClass("invitations.go:InviteGlobalWithLink", "post-commit-checked:the invitation grants nothing until it is accepted; the accept (completeInvitationAccept) re-checks the inviter and grants through the fenced createUser/assignUserRole")
	registerActorLivenessClass("invitations.go:RequestProjectAccess", "no-grant:the requester files a request; the approval is the grant and is fenced (finalizeAccessRequestApproval)")
	registerActorLivenessClass("invitations.go:RejectAccessRequest", "restricting:rejects a pending request")
}
