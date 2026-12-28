- **INV-ADMIN-restore-refusal-recorded** An `admin restore` refused after its archive was opened
  (an unsupported or retired format, an unreadable or unsafe entry, a failed preflight, a key
  unwrap or manifest-signature failure, an archive recording a newer DEK rotation protocol, the
  rollback protection, a BROKEN or keyless archive audit chain found by the pre-install
  verification) appends one `admin.restore_refused` event (actor `admin_cli`, success
  false) to the target's audit chain through `writeAdminAuditEvent`. Its description holds the
  reason class (`restoreRefusal*` constants) and the host name only, never the refusal's error
  text. It is written only into an existing chain (a non-empty SQLite file with `audit_events`,
  read through a read-only open, or a PostgreSQL database with the audit schema); otherwise, or
  when the write fails, the refusal is one `admin.restore_refused class=... host=...: not
  recorded in the audit chain (...)` line on stderr and no database or schema is created. The
  refusal error is returned unchanged either way. The target refusals that run before
  extraction (populated or non-empty target, a newer recorded protocol, key files present)
  write nothing, as their byte-identical promise requires. `admin.restore_refused` is a
  `rollbackBookkeepingEventTypes` entry, so it never makes a destination newer than an archive.
  Why: #5332, a refused restore left no audit trace. Guard:
  `server/admin/restore_refusal_audit_test.go` (every class on SQLite; signature, newer
  protocol and a fresh database on PostgreSQL, pg-gated; the fresh-target and audit-outage
  fallbacks) and, for the `audit-chain` class,
  `restore_broken_chain_keeps_previous_db_test.go` (SQLite, over a working deployment).
  **Not covered**: a restore that fails after the rollback check (the load, the
  commit) is covered by the restore journal, not by this row; writing into an older-schema
  target goes through the storage factory, which may migrate it first.
<!-- section: Backup and restore -->
