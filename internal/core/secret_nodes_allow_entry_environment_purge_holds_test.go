// One file per entry; never append to a shared list. See registry_entries_test.go.
package core

func init() {
	registerSecretNodesRawSQLAllow("internal/storage/store/local_purge_environment_refs.go:EnvironmentPurgeHolds", secretNodesRawSQLAllowEntry{
		reason: "environment purge hold (ENV-PURGE-REFS-1): any secret node naming the environment, soft-deleted ones included, keeps it from being purged. A soft-deleted secret before its own purge date still names it, and purging the environment under it would leave secret_nodes.environment_id dangling, which restore refuses.",
	})
}
