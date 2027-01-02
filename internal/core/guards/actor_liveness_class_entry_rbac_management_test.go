package guards

// actorLivenessClasses rows for internal/core/rbac_management.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("rbac_management.go:AssignUserRole", "delegates:assignUserRole")
	registerActorLivenessClass("rbac_management.go:SetUserRoles", "delegates:replaceUserRoleSet")
}
