### Security

- A server start whose key directory holds `dek.key.pending` against a freshly migrated database that records no DEK is now refused with `ErrPendingDEKWithoutDEKEpoch`, and the pending file is left in place. Before, the migration rows `CreateStorage` writes to `system_metadata` (and, with `key_dir_lock: database`, the lock-mode row) counted as "this database is in use": the file was moved aside and the server started on the wrong, empty database. Only the DEK/KEK epoch, DEK creation time, rotation protocol and rotation redo marker rows, or a row in a swept table, count now (#6101).

### Fixed

- `admin encryption rotate-kek` and `migrate-provider` on SQLite now re-sign the host witness `.audit-highwater-witness` under the new checkpoint key together with the high-water mark, so `admin verify-audit --checkpoint-key-file <new key>` reads `VALID` straight after the rotation, as `docs/operator/key-rotation-runbook.md` section 5 says. Before, the witness kept the old key version and the verdict was `INDETERMINATE` (exit 2). A witness altered afterwards still reads `INDETERMINATE`. On a deployment rotated with an earlier build, the witness stays under the old key until the server's next checkpoint that advances the high-water mark; until then pass the old key with `--previous-checkpoint-key-file` (#6114).
