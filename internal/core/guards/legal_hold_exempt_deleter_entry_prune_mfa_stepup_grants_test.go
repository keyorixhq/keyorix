// One file per entry; never append to a shared list. See registry_entries_test.go.
package guards

func init() {
	registerLegalHoldExemptDeleter("PruneMFAStepUpGrants", legalHoldExemptDeleter{
		reason: "a step-up grant row is an operational copy; its creation is audited as mfa.stepup_verified, which " +
			"is never purged: server/scheduler_mfa_stepup_grant_prune.go:28-33 (\"not legal-hold-gated ... pruning " +
			"the row itself never destroys evidence\"), so a hold would only grow the table.",
	})
}
