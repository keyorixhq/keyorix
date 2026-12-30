# Registry tables: one file per entry; never append to a shared list.

Same pattern as `server/faultops/REGISTRY-ENTRIES.md`: each row is its own `_test.go`
file registering itself from `init()`, so two PRs that add a row never conflict.

| Table | New row = a new file | Register function |
|---|---|---|
| `rawStorageHandleAllowlist` | `raw_storage_handle_allow_entry_<slug>_test.go` | `registerRawStorageHandleAllow` |

`rawStorageHandleAllowlist` is read by `TestRawStorageHandleUsesAreAllowlisted`
(`raw_storage_handle_allowlist_guard_test.go`). One entry per production file that uses
`(*core.KeyorixCore).Storage()`: the repo-relative path, the exact uses (`rawStorageCalls`:
use key to count, where the key is the storage method called, `passed to <callee>` or
`type-assert <T>`), the
class (`rawStorageClassInfra` or `rawStorageClassRequestPath`) and the reason. Add the
matching row to `docs/raw-storage-handle-callsites.md`. Do not add a literal to the
table's declaration (it is empty on purpose). A duplicate path panics at package init.
