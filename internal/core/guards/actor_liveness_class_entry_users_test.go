package guards

// actorLivenessClasses rows for internal/core/users.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("users.go:CreateUserAudited", "delegates:createUser")
}
