### Security
- **Published audit anchors (ADR-127 §5, Amendment 1).** New
  `audit.anchor_publication.dir` (off by default): every signed audit
  checkpoint is published as an `export-checkpoint` file in a directory outside
  the database, and the server reads the newest one back at start and at the
  start of every full verification. A rollback of the whole audit trail made
  while no server runs (a database snapshot or PITR restore, also after
  `admin restore --allow-rollback`) now reads BROKEN on the next start without
  a scheduled `admin audit export-checkpoint`. A missing or unreadable directory
  refuses the start; a failed publication never refuses audit writes and is
  reported as `not_proven`. `admin verify-audit` takes a repeatable
  `--anchor-dir`, with the same semantics as `admin restore` and
  `admin audit accept-loss`. On an existing trail the first start publishes a
  catch-up anchor and writes a `system.audit_anchor_publication_enabled` event;
  from then on an empty directory reads BROKEN, and so does an anchor signed
  under the current key and a seal list the database does not hold (a restore
  to a copy from before an accepted loss); the server then refuses to write a
  checkpoint over that trail. On PostgreSQL with the key unset,
  `admin validate --posture` says a whole-trail rollback is not detected. See
  `docs/configuration.d/audit__anchor_publication__dir.md`.
