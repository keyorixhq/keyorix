package guards

// actorLivenessClasses rows for internal/core/secret_suspend.go (TestActorLiveness_EveryPreReadIsFencedOrClassified).
func init() {
	registerActorLivenessClass("secret_suspend.go:SuspendProjectSecretsWithOptions", "restricting:suspends secrets")
	// ACCOUNT-STATE-TAILS-2 item 2: a resume restores value reads for every grantee
	// (reinstatement, like RestoreEnvironment), so the write is fenced in ResumeSecret.
	registerActorLivenessClass("secret_suspend.go:ResumeProjectSecrets", "delegates:ResumeSecret")
}
