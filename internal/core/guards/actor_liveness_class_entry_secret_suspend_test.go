package guards

// actorLivenessClasses rows for internal/core/secret_suspend.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("secret_suspend.go:SuspendProjectSecretsWithOptions", "restricting:suspends secrets")
	registerActorLivenessClass("secret_suspend.go:ResumeProjectSecrets", "no-grant:un-suspends secrets; nobody's roles, shares, ACLs or ownership change")
}
