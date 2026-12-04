- **INV-STORAGE-catalog-read-fails-closed** A catalog read that fails is never treated as "table,
  column or index absent" where the answer skips a trigger install, an integrity check, the
  schema-epoch refusal or a data rewrite: the trigger installers and cache-epoch installers in
  `internal/storage/store` (`storeTableExists`, `secretNodesTableExists`, `tableExistsRaw`,
  `tableprobe.HasColumn`), `checkSchemaEpochFor` / `InspectMigrationState` / `SchemaEpochIsCurrent`
  and the role-grant PK rebuild (`tableExistsErr`, `columnExistsErr`) return the error; the trigger
  integrity check keeps every target when the catalog cannot be read. gorm's `HasColumn` / `HasIndex`
  and the bare `tableExists` / `columnExists` helpers drop the query error, which is fine only where
  "absent" ends in a statement that fails loudly (the add-if-missing migration steps). Why: #5111
  (#5095 for `HasTable`). Guard: `internal/storage/tableprobe/no_fail_open_catalog_guard_test.go:TestNoFailOpenCatalogHelpers`
  (planted-violation cases in the same file), `catalog_read_failure_test.go` in `internal/storage`
  and `internal/storage/store`. **Not covered**: a helper that drops the error under a name the
  guard does not list, `rolePKIsComplete` / `indexExists` (a wrong answer ends in a loud or
  harmless statement), and the cli/ and operator/ modules.
