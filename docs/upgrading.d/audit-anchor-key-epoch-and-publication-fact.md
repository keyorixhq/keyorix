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
  ignores it and walks the chain from genesis, which reads BROKEN once rows were purged. What its next
  purge writes depends on the binary: v0.97.0 has no purged-break layout and writes a v2 anchor, which
  on PostgreSQL the layout trigger refuses while its current body is installed (see the mixed-version
  item below); a build that carries the v4 purged break but not v4p records the break, which only an
  ADR-134 segment restart clears. Do not
  downgrade past this release after a purge has run with anchor publication on.
- **Mixed-version window (rolling upgrade with several replicas).** With anchor publication on, every
  audit purge on the new binary that reaches into the chained rows writes the `v4p` retention anchor
  (`internal/core/audit_retention.go`: `pub := anchorPublicationSince(prev)`, then, when that is 0,
  `auditAnchorMarkerIDIn`; the anchor is written by `persistAuditRetentionAnchor`, which stores a
  `v4p` value whenever `pubSince != 0`, `signedAuditRetentionAnchorValue` in
  `internal/core/audit_retention_anchor.go`). A replica still on the previous release cannot parse
  it: `audit_retention_anchor.go` states "An older binary cannot parse the twelve fields and walks
  from genesis, which fails closed", and a chain whose first rows were purged does not verify from
  genesis, so that replica reads the chain as BROKEN. A v0.97.0 replica already reads it as BROKEN
  before any purge, from the first version 3 row ("event modified"). The purge changes its reason to
  "prev_hash does not link to the preceding event" (`scripts/drills/rolling-upgrade-native.sh` legs b
  and c; the note on replicas on v0.97.0 during a rolling upgrade has the rest). **Do not run an audit purge until every
  replica runs this release.** The purge is the HTTP admin job `POST /api/v1/admin/jobs/purge-audit-logs`
  (`server/http/handlers/audit_retention_handler.go`, route in `server/http/router.go`); nothing
  schedules it (`PurgeAuditLogs` has no other caller), so holding it back is an operator decision
  and no setting needs to change. On PostgreSQL the layout trigger
  (`internal/storage/store/audit_retention_anchor_trigger.go`) refuses an older binary's purge over
  a `v4` anchor ("a Keyorix binary older than this database's schema ran a retention purge; run it
  on an upgraded replica"), so such a purge rolls back whole. The drill's leg c observed exactly this
  from a v0.97.0 replica: HTTP 500, that message with SQLSTATE 23514 in its log, the v4p anchor
  unchanged and none of the rows removed. v0.97.0 has no purged-break layout
  (`git grep retanchor-v4 v0.97.0 -- internal/core` finds nothing): its purge
  (`internal/core/audit_retention.go` at v0.97.0) reads no anchor it cannot parse and writes a v2
  value, which is the write the trigger refuses. The guard is not complete in two ways. It compares
  only the stored tag, so a replica on a build that does know the v4 purged break but not v4p writes
  a v4 value over the v4p one and the trigger accepts it; the chain then stays BROKEN until an
  ADR-134 segment restart. No tagged release is such a build (v0.97.0 has neither layout), so this
  applies to pre-release `main` builds only. And the trigger function is rewritten on every boot: an
  older replica that restarts puts its own body back (v2 guard only, v4 to v2 allowed) until an
  upgraded replica boots again (comment in `audit_retention_anchor_trigger.go`); the schema-epoch
  floor (16 on this release, `docs/operator/upgrade-rollback.md`) stops a v0.97.0 replica from
  restarting, so the window exists only for an older replica that is still running. What a v0.97.0
  replica's purge does to a database whose trigger body was replaced has not been run: pending e2e VM.
  There is no automatic check yet that refuses a purge while an older replica is registered.
