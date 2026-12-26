// One file per entry; never append to a shared list. See registry_entries_test.go.
package guards

// The audit chain re-encoding rewrites entry_hash/prev_hash of every chained
// row, but its own pre-flight refuses a chain that holds a gap or a broken
// link (storage.ErrAuditChainReencodeRefused), and a restarted chain always
// holds the break the restart closed. So while a restart is unfinished it
// rewrites nothing: TestRestart_ChainReencodeWhileUnfinished_RefusedByPreflight
// (internal/core). The dry run persists nothing.
func init() {
	registerRestartUnfinishedExempt("internal/core.MigrateAuditChainEncoding", restartUnfinishedExemptEntry{
		reason: "the re-encoding pre-flight refuses the break every restarted chain holds " +
			"(TestRestart_ChainReencodeWhileUnfinished_RefusedByPreflight, internal/core); the dry run writes nothing.",
	})
}
