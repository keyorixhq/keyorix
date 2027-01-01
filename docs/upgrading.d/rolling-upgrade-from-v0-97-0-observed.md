## Replicas on v0.97.0 during a rolling upgrade: what they answer, what they verify, and the checkpoints they block

Applies to a PostgreSQL install with more than one replica that upgrades from v0.97.0 while an old
replica keeps serving. This note corrects §6zzo and adds what it did not describe. Every statement
below comes from `scripts/drills/rolling-upgrade-native.sh`, the native drill this release adds:
a v0.97.0 server and a server of this release run side by side on one database (the letter after
"leg" is the section of the drill). Stopping every old replica before the first new one starts
(`docs/SELF_HOSTING.md`, rolling upgrades) is still the advice; this note describes what happens if
you do not.

- **Secret reads and changes on the old replica fail with HTTP 500, not 503.** §6zzo says
  v0.97.0 answers 503 `audit_unavailable`. The drill sees this instead:
  - A secret value read answers 500 with the message "Failed to record audit trail" (leg a).
  - A secret create or update answers 500. The change rolls back: no row is created, and the
    value the new replica wrote is unchanged (leg a).
  - Only grant-shaped changes, such as creating a personal access token, answer
    503 `audit_unavailable` ("could not record the change in the audit log; nothing was changed,
    retry") (leg d).

  Secret metadata reads and secret lists still succeed (200), as do sessions and tokens created on
  either replica (leg d). So alert on 500s from old pods as well as 503s.
- **The old replica reads the chain as BROKEN as soon as the new replica writes, with or without
  a purge.** Its `GET /api/v1/audit/verify?full=true` answers `broken` ("the recorded entry_hash
  does not match this row's contents ... (event modified)") from the first version 3 row, because it
  does not know that encoding (leg b). The new replica reads the same chain as VALID (leg b).
- **A verification on the old replica stops the new replicas from writing checkpoints.** Both
  replicas keep verification state in one shared record. When the old replica runs a full
  verification, or its checkpoint is refused, it records a failure there. After that,
  `POST /api/v1/audit/checkpoint` on a new replica, and its scheduled checkpoint, answer 409:
  "refusing to checkpoint: a verification failure was recorded at ... — investigate, then run a
  full verification" (leg b). The new replica's log shows `Audit-checkpoint scheduler error:
  refusing to checkpoint`.
  - This needs no operator action. v0.97.0's checkpoint scheduler ticks when the server starts and
    then every 24 hours ("Audit-checkpoint scheduler enabled ... first tick in 0s" in its log, leg
    e). Each tick writes a checkpoint, and the drill's checkpoint through the old replica records
    the failure in the same way (leg b).
  - A full verification on a new replica (`GET /api/v1/audit/verify?full=true`, or
    `keyorix audit verify --full`) reads VALID and clears the failure. The next checkpoint is
    written (leg b). The old replica records the failure again the next time it verifies.
  - After the old replica has stopped, the new replica's own scheduler clears a failure that names
    a row, once a rolling re-walk it started after the failure has completed. In the drill the
    scheduler ran every 3 seconds, and the next checkpoint was written within one tick (leg e).
    With the default schedule (a tick every 24 hours, a re-walk spread over 7 ticks) that takes
    up to about a week. This is derived from the code (`clearAuditVerifyMarkers` in
    `internal/core/audit_verify_state.go`), not measured.
  - A failure recorded by a refused checkpoint names no row, and only a full verification clears
    it.

  So after the last old replica is gone, run one full verification on a new replica and confirm
  the next checkpoint is written.
- **Issue #6330, the purge window, as observed.** With `audit.anchor_publication.dir` set, a
  purge on the new replica writes the v4p retention anchor (twelve fields under the `v4` tag). It
  removes the rows older than the cutoff, and the new replica still reads VALID and writes
  checkpoints (leg c).
  - The old replica's BROKEN reason changes from "event modified" to "prev_hash does not link to
    the preceding event". This is the purge break #6330 describes: the old replica walks from
    genesis into the purged rows (leg c).
  - The old replica's own purge is refused by the PostgreSQL layout trigger. It answers 500, and
    the old replica's log shows "a Keyorix binary older than this database's schema ran a
    retention purge; run it on an upgraded replica (SQLSTATE 23514)". The purge rolls back whole:
    the anchor stays v4p and the rows it would have removed are still there (leg c).
  - No segment restart (ADR-134) is needed on this pair. The chain the new replicas read never
    broke, and the old replica's view is repaired by replacing the replica, not by repairing the
    chain (leg e).
- **Finishing the rollout.** The v0.97.0 binary is refused on restart ("minimum compatible schema
  epoch of 16") (leg e). The same instance restarted on this release reads VALID and writes a
  checkpoint. Its purge removes the rows the old replica could not purge. Afterwards
  `keyorix-server admin verify-audit --checkpoint-key-file <key>` reports VALID (leg e). Without
  the key file it reports INDETERMINATE: it cannot authenticate the retention gap the purges
  left.
