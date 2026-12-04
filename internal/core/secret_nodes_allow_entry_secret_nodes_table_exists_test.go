// One file per entry; never append to a shared list. See registry_entries_test.go.
package core

func init() {
	registerSecretNodesRawSQLAllow("internal/storage/store/secret_node_cache_epoch.go:secretNodesTableExists", secretNodesRawSQLAllowEntry{
		reason: "Catalog metadata, not a row reader: it asks tableprobe.Exists whether the secret_nodes table exists (sqlite_master / information_schema, #5111) before the cache-epoch trigger is installed or checked, and reads no secret_nodes row, so deleted_at has no meaning here.",
	})
}
