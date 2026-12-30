package guards

// actorLivenessClasses rows for internal/core/rbac_roles.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("rbac_roles.go:DeleteRole", "restricting:deletes a role and every grant of it")
}
