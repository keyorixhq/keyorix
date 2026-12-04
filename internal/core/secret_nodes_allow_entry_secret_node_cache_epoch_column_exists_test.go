// One file per entry; never append to a shared list. See registry_entries_test.go.
package core

func init() {
	registerSecretNodesRawSQLAllow("internal/storage/store/secret_node_cache_epoch.go:secretNodeCacheEpochColumnExists", secretNodesRawSQLAllowEntry{
		reason: "Catalog metadata, not a row reader: it asks tableprobe.HasColumn whether secret_nodes has the cache_epoch column (pragma_table_info / information_schema, #5111) before the column is added, and reads no secret_nodes row, so deleted_at has no meaning here.",
	})
}
