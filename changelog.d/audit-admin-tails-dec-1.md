### Security
- **A refused `keyorix-server admin encryption` command no longer leaves audit rows for an action that never started.** The encryption commands now write their audit event inside the operation, after its own refusal checks (wrong passphrase, a live server holding the key lock, missing keys, an unresolved restore) and before its first write. Before, a refused command left the event plus an `<event>_failed` row. `rotate-kek` and `migrate-provider` now record themselves the same way: on an audit outage they exit non-zero with the keys untouched, where they used to change the key and print a note. `init` and `auth-encryption enable` on an install without keys still write the event before the step that checks the passphrase, because creating the keys is that check.
- **`admin init` and `admin migrate` exit non-zero when their audit event cannot be written** (they printed a note and exited 0). Both are safe to re-run, and the re-run records them. The one run that stays unrecorded is `admin init` on PostgreSQL before `admin migrate` has created the schema: see `docs/operator/known-limitations.md`.

### Fixed
- **The audit page labels the `admin.encryption.*_failed` events and `notification.failed`.** The web check that every emitted audit type has a label (`web/scripts/audit-actions.mjs`) now also finds the `<event>_failed` types the admin commands build at run time, and constants declared as `const name = "..."`.

### Documentation
- **`docs/operator/restore-failure-modes.md` step 6:** a failed audit write keeps the restore journal, the server refuses to start, and `admin restore --recover` writes the missing events.
