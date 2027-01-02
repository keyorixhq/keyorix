package guards

// actorLivenessClasses rows for internal/core/project_members.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("project_members.go:AddProjectMember", "delegates:addProjectMember")
	registerActorLivenessClass("project_members.go:addProjectMember", "delegates:assignUserRole")
	registerActorLivenessClass("project_members.go:SetProjectMemberRole", "delegates:replaceUserRoleSet")
}
