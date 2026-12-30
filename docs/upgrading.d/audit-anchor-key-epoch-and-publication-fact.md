## Published audit anchors: earlier-key anchors, the signed publication fact, and directories with no authentic anchor

Applies when `audit.anchor_publication.dir` is set, or `admin restore --anchor-dir` is used (ADR-127).
Nothing changes for an install that never turned anchor publication on.

- **An anchor signed under an earlier checkpoint key that certifies more than the database.** Before,
  servers and `admin restore` ignored it. Now a server reads `not_proven`, naming the file and its key
  version, and `admin restore` refuses with INDETERMINATE (nothing written) when the file's head id is
  past the archive's newest event. If the rollback is deliberate, pass `--allow-rollback`, then move the
  file out of the directory and keep it as evidence; servers read `not_proven` while it stays.
- **The fact that publication was on is kept in signed state.** The marker event
  `system.audit_anchor_publication_enabled` is an ordinary audit row, and a retention purge removed it;
  an emptied anchor directory then read as a fresh install. The purge now signs the marker's id into
  the retention anchor (`audit_retention_anchor`, a twelve-field value under the `v4` tag). An emptied
  directory reads BROKEN after such a purge too, and `admin restore` and `admin audit accept-loss`
  refuse an empty configured directory on the same evidence.
- **A directory that holds files, none of which authenticates under the current key, once publication
  has been on** now reads BROKEN instead of `not_proven`. The one exception is the window after a
  checkpoint key change, before the newest checkpoint is re-published under the new key: when the
  files are signed under the key version the completed key transition replaced, the server still
  reads `not_proven`. Copy this deployment's anchors back, or mount the right directory.
- **Downgrade.** A binary from before this change cannot parse the new retention anchor value. It
  ignores it and walks the chain from genesis, which reads BROKEN once rows were purged, and its next
  purge records that as a purged chain break, which only an ADR-134 segment restart clears. Do not
  downgrade past this release after a purge has run with anchor publication on.
- **Mixed-version window (rolling upgrade with several replicas).** With anchor publication on, every
  audit purge on the new binary that reaches into the chained rows writes the `v4p` retention anchor
  (`internal/core/audit_retention.go`: `pub := anchorPublicationSince(prev)`, then, when that is 0,
  `auditAnchorMarkerIDIn`; the anchor is written by `persistAuditRetentionAnchor`, which stores a
  `v4p` value whenever `pubSince != 0`, `signedAuditRetentionAnchorValue` in
  `internal/core/audit_retention_anchor.go`). A replica still on the previous release cannot parse
  it: `audit_retention_anchor.go` states "An older binary cannot parse the twelve fields and walks
  from genesis, which fails closed", and a chain whose first rows were purged does not verify from
  genesis, so that replica reads the chain as BROKEN. **Do not run an audit purge until every
  replica runs this release.** The purge is the HTTP admin job `POST /api/v1/admin/jobs/purge-audit-logs`
  (`server/http/handlers/audit_retention_handler.go`, route in `server/http/router.go`); nothing
  schedules it (`PurgeAuditLogs` has no other caller), so holding it back is an operator decision
  and no setting needs to change. On PostgreSQL the layout trigger
  (`internal/storage/store/audit_retention_anchor_trigger.go`) refuses an older binary's purge over
  a `v4` anchor ("a Keyorix binary older than this database's schema ran a retention purge; run it
  on an upgraded replica"), so such a purge rolls back whole. That guard is not complete: its own
  comment says an older replica that restarts during the rollout puts its own trigger body back
  (v2 guard only) until an upgraded replica boots again. If an older replica did serve a purge, the
  chain stays BROKEN until an ADR-134 segment restart. There is no automatic check yet that refuses
  a purge while an older replica is registered.
