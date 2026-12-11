// One file per entry; never append to a shared list. See registry_entries_test.go.
package guards

func init() {
	registerLegalHoldExemptDeleter("PruneLoginAttempts", legalHoldExemptDeleter{
		reason: "login_attempts rows are rate-limit state with a 15-minute window, not records a hold preserves: " +
			"server/scheduler_login_attempt_prune.go:19-22 (\"ephemeral rate-limit data (never legal evidence), so this " +
			"is deliberately NOT subject to legalHoldBlocks\"; a hold that stopped the prune would let failed logins " +
			"from rotating IPs grow the table without bound) and docs/adr-040-distributed-rate-limiting.md:34-39 " +
			"(\"the limiter table must stay bounded\"). Each prune that removes rows is itself audited " +
			"(data.login_attempts_pruned, fail closed).",
	})
}
