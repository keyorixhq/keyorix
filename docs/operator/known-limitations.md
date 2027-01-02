# Operator known limitations

What a pilot operator can meet today that the product does not do, or does only in part. Each
entry says what you see, whether data or access decisions are affected, the workaround, where it
is tracked and when the fix is due. Every entry was re-checked against `origin/main`
(`95085b82b`, 2026-12-01) in the code or the test named in it; the anomaly-detection,
password-KEK salt and CAPTCHA entries were checked against `7d6f84d9d` (2026-12-02); the
multi-replica entries and the "Fixed" section against `dc3955cea` (2026-12-04); the SCIM group
and machine peer-token entries against `5a5ce43ac` (2026-12-14). Update
this page when a decision lands. Items that were limitations and are now fixed are in the last
section, with the release that contains the fix.

The status of every runbook gap, with the command or test that proves it, is in
[pilot-runbook-gaps.md](pilot-runbook-gaps.md).

## Keys and audit chain

- **The audit trail is tamper-evident, not tamper-proof: against someone who can write to the
  database, events written since the last checkpoint are not protected, and nothing is protected
  without an anchor held off the database host.** The hash chain is unkeyed, so a database writer
  can recompute it. Signed checkpoints (on by default when encryption is configured, written every
  24 h by default, setting `audit_checkpoints.schedule`) cover only the rows up to the last
  checkpoint. Rows written since the last checkpoint can be changed, deleted, reordered or
  extended and still verify, and the server certifies the result at its next checkpoint. A writer
  who also removes every checkpoint, the high-water mark and the verification-state row, and
  recomputes the chain, leaves the trail reading `VALID` even when the checkpoint key is supplied;
  only an anchor kept off the database host catches that, and only up to the newest anchor that
  survives there. Publication of such anchors (`audit.anchor_publication.dir`) is off by default.
  The machine identity of an event (`machine_identity_id`, also `request_id`) is outside the hash
  chain by design (ADR-029): changing it is never detected.
  - You see: nothing. `audit verify` and `admin verify-audit` print `VALID` (exit 0).
  - Data or access: a changed event in the window, a rewritten history without an anchor, or a
    re-attributed machine actor reads as authentic.
  - Workaround: set `audit.anchor_publication.dir` to a directory on another volume than the
    database and copy it off the host (see the next entries and "With anchor publication on");
    shorten `audit_checkpoints.schedule` to narrow the window; keep a SIEM copy of the events
    (SIEM forwarding is best effort: alert on `keyorix_siem_forwards_total{outcome=~"failed|dropped"}`
    and set `audit.siem.spool_dir`).
  - Proof: [audit-chain.md](../security/threat-models/audit-chain.md) AUDIT-1 and section 4;
    `TestTruncationProof_*` in `internal/auditverify/truncation_proof_test.go`.
  - Tracked: no issue yet. Fix trigger: none set.
- **`admin backup` accepts a chain broken by a modified row (exits 0, and the restore of the
  archive is refused).** Accepted limitation, pending the product decision on whether `admin backup`
  should refuse a broken chain. `admin backup` does not run the audit verification. On a chain
  broken by a modified row it exits 0 and writes an archive that carries nothing about the break.
  `admin restore` of that archive verifies the loaded chain before install and refuses it.
  - You see: `Backup written to ... .tar.gz (...)` and exit 0 on the backup; on the restore,
    `verify-audit on the restored database: BROKEN (event #N's recorded entry_hash does not match
    the row's contents ...) -- checked before install`, then `refusing to restore: the archive's
    audit chain is BROKEN (...) -- nothing was installed` and exit 1, the target left as it was.
  - Data or access: nothing is lost, but the archive is not a known-good restore point, and the
    exit 0 of the backup says nothing about the chain.
  - Workaround: run `keyorix-server admin verify-audit` before `admin backup` and keep its result
    with the archive; restore only an archive taken before the break
    ([audit-chain-break-runbook.md](audit-chain-break-runbook.md) sections 7 and 8).
  - Proof: step 4.24 of [pg-pilot-proof.md](../operations/pg-pilot-proof.md) (PostgreSQL, a row
    changed with `UPDATE audit_events SET description=...`); the same result on SQLite is recorded
    in the runbook.
  - Tracked: no issue; the decision is open (NEEDS ADMIN). Fix trigger: that decision.
- **With `encryption.enabled=false`, an audit retention purge cannot tell which of the rows it
  removed were broken.** Without a checkpoint key the purge writes no anchor, so nothing records
  that a removed row had been modified. Afterwards a purge of a modified row and a purge of a sound
  row read the same: `audit verify` reports the chain as not valid, with a link break at the first
  surviving event, and the reason text is identical. The break is never reported as valid; it is
  only indistinguishable from an honest unkeyed purge until a keyed purge runs. This is a limit of
  running without a key, not something the product can fix. Proof:
  `TestAuditRetention_UnkeyedPurge_BrokenAndSoundReadAlike` in
  `internal/core/audit_review_characterisation_test.go`.
- **`admin init` on PostgreSQL is not in the audit chain when the schema does not exist yet.**
  Every other run of `admin init`, and every `admin migrate`, is recorded strictly: if the audit
  event cannot be written the command exits non-zero, and running it again records it (both are
  safe to re-run). Neither can write its event before it acts: init runs before the chain exists,
  and the audit write of migrate opens the database the same way the migration does.
  - You see: `note: not recorded to the audit chain: the database has no schema yet` from
    `keyorix-server admin init`.
  - Data or access: none. Init leaves a PostgreSQL database alone until `admin migrate`, and
    writing the event would create the schema. The next `keyorix-server admin migrate` creates
    the schema and records its own event.
  - Workaround: none needed; the init run is visible only in your shell history or deployment
    logs.
  - Tracked: by design, pinned by `TestAdminInit_PostgresWithoutSchema_UnrecordedByDesign`
    (`server/admin`, needs `KEYORIX_TEST_PG_DSN`). Fix trigger: none set.
- **No command reverses a DEK rotation.**
  - You see: `keyorix-server admin encryption --help` lists no such command.
  - Data or access: none until you need to go back; going back loses the writes made since.
  - Workaround: take a backup before rotating; to go back, restore that archive with `admin
    restore --overwrite-existing --replace-existing-data` (plus `--allow-rollback` if the restore
    refuses an archive that is behind the host's audit trail), otherwise roll forward. The
    procedure and what a restore loses are in
    [key-rotation-runbook.md](key-rotation-runbook.md#6-rollback), section 6.
  - Today: after a committed DEK rotation the old DEK exists only in archives taken before it, so
    the ways back are rotating forward again or restoring such an archive.
  - Tracked: #4823. Design: [decision paper, reversing a DEK
    rotation](../adr-draft-dek-rotation-reverse.md) (Proposed 2026-12-05, waiting for the owner's
    decision). It recommends no reverse command: roll forward, and restore-test the pre-rotation
    archive before rotating. Fix trigger: none set.
- **A backup archive is bound to the master passphrase it was taken under.** `rotate-kek` does not
  invalidate an older archive, but restoring it needs the passphrase that was current when it was
  taken, and puts the host back on that key set.
  - You see: the pre-rotation archive restored with the **new** passphrase: `failed to unwrap DEK
    — wrong passphrase or corrupted key file`; with the **old** one and no `--allow-rollback`:
    `refusing to restore: this backup's audit trail (...) is ... event(s) BEHIND this host's own
    last known state`.
  - Data or access: with `--allow-rollback` the restore succeeds, the old passphrase starts the
    server, the new one is refused, the rotation is undone and every write since the archive is
    gone.
  - Workaround: take a fresh backup right after every KEK rotation and rely on that one; keep an
    old passphrase as long as the archives made under it; to recover data without undoing the
    rotation, restore onto a separate host ([key-rotation-runbook.md](key-rotation-runbook.md)
    section 6.3).
  - Tracked: [pilot-runbook-gaps.md](pilot-runbook-gaps.md) row 4c. Fix trigger: none set.
  - Proof: `scripts/drills/kek-archive.sh`, run 2026-12-04 at `dc3955cea` on SQLite and on
    PostgreSQL: `KEK ARCHIVE DRILL PASSED` (steps A to D).
  - After a leaked passphrase: the four steps in order are in
    [key-rotation-runbook.md](key-rotation-runbook.md#leaked-master-passphrase-the-response-in-order),
    section 1. Every archive taken before the DEK rotation stays readable with the leaked
    passphrase.
- **After a restore, dynamic credentials issued since the archive are not tracked.** A restore
  puts back the lease table as the archive holds it. A database user issued after the archive
  still exists on its target, but no lease row names it, and the expiry sweep, the lease lists
  and revocation all start from the lease table (`ListExpiredActiveLeases`,
  `internal/storage/store/local_dynamic.go`), so nothing in Keyorix will ever revoke it. A lease
  revoked after the archive reads `active` again although its user is already gone from the
  target; its later revocation finds nothing to drop.
  - You see: nothing. The restore reports success and the lease views show the archive's state.
  - Data or access: a PostgreSQL role is created with `VALID UNTIL` (the lease's expiry), so it
    stops logging in at that time, but the role stays. MySQL, MongoDB and Redis users have no
    expiry on the target: an untracked one keeps working until someone drops it. AWS STS, Azure
    and GCP credentials and Kubernetes tokens expire on their own lifetime; a revocable Kubernetes
    lease also leaves its bound Secret in the namespace.
  - Workaround: after a restore, on each target list the users whose names start with `kx_dyn_`
    (PostgreSQL, MySQL, MongoDB, Redis) and drop those that no `active` lease in the restored
    database names as its role name; in Kubernetes, delete the `keyorix-dyn-*` Secrets that no
    `active` lease names.
  - Tracked: no issue; audit FABLE-INFOSEC-DATA-1, finding F5. Fix trigger: none set.
- **No warning when replicas use the password KEK provider without a shared `kek.salt`.** Every
  replica must have the same master passphrase **and** the same `kek.salt` and DEK file
  (ADR-039). Nothing checks this when the configuration is loaded: a replica that is missing
  `kek.salt` generates a new random one on start (the password provider's `ensureSalt`) and
  then cannot unwrap the DEK.
  - You see: `failed to unwrap DEK — wrong passphrase or corrupted key file` on that replica,
    although the passphrase is right.
  - Data or access: that replica does not start; nothing is written with a wrong key and the
    other replicas are not affected.
  - Workaround: copy the DEK file, `kek.salt` and `keyset.manifest.json` to every replica's key
    directory before its first start ([multi-replica-keys.md](../multi-replica-keys.md)), or
    use the `file` or `env` key provider, which needs no salt (ADR-039).
  - Tracked: ADR-039, "Deferred". Fix trigger: none set.
- **Notification channel URLs saved while encryption was off stay in plaintext until the server
  next starts with encryption on, or a DEK rotation runs; `admin encryption upgrade-aad` does not
  encrypt them.** A webhook, Slack or Teams URL is a bearer credential. Saved with encryption off,
  it sits in `notification_channels.url_enc` as plaintext behind a one-byte tag (`0x01`).
  `upgrade-aad` only binds the additional authenticated data of ciphertext that already exists and
  does not touch this table, so those rows are the same after it. A DEK rotation does encrypt
  them and counts them in its `notification_channels: N` figure, not in "legacy AAD upgraded",
  which stays 0 for them; use the check query below to confirm.
  - You see: nothing. The channel keeps working.
  - Data or access: the URL is readable by anyone who can read the database or a backup of it,
    until the row is encrypted. Once encryption is on, the server encrypts every such row at its
    next start and refuses to start if one cannot be encrypted, so the exposure ends at the first
    restart with encryption on; it lasts longer only while the server is not restarted after
    encryption is turned on.
  - Check: on SQLite, `sqlite3 <db> "select id from notification_channels where
    substr(hex(url_enc),1,2)='01';"`; on PostgreSQL, `select id from notification_channels where
    substring(url_enc from 1 for 1) = '\x01'::bytea;`. No rows means none is left in plaintext.
  - Workaround: start the server with encryption on (its start-up backfill logs
    `notification channel URL encryption backfill: migrated N channel(s)`), or run
    `keyorix-server admin encryption rotate --confirm`, whose sweep re-encrypts them under the new
    DEK. Copies of the database made before that, and a SQLite or PostgreSQL file not yet
    vacuumed, still hold the old plaintext.
  - Tracked: `aadUpgradeExemptions` in `internal/encryption/upgrade_auth_aad_coverage_test.go`
    (the `upgrade-aad` exemption this entry documents). Fix trigger: none set.
- **PostgreSQL has no audit high-water witness: a whole-trail rollback of the database is not
  detected, and `audit verify` reads `VALID` after it, unless `audit.anchor_publication.dir` is
  set.** With that key set, the server publishes every checkpoint into the directory and reads the
  newest anchor back at start and on full verification (see "With anchor publication on" below);
  the rest of this entry describes an install without it. `keyorix audit verify` and
  `keyorix-server admin verify-audit` detect a changed, inserted, deleted or reordered event
  still in the database; they do not detect the restore of the whole database to an earlier
  consistent point (a snapshot, an older dump, point-in-time recovery) made while no server runs:
  the events written after that point are gone without trace, and the next checkpoint certifies
  the shorter trail. On SQLite the server reads the witness file when it starts (before it serves
  requests) and at every checkpoint write and, when it certifies more than the database (an older
  copy of the file put back, or committed transactions lost from a damaged write-ahead log), leaves
  it in place and records a verification failure, so the status and `keyorix-server admin
  verify-audit` on the configured database read `BROKEN`; a `--db` copy is not compared with it.
  `BROKEN` does not stop the server or refuse requests: it is the status, the
  `keyorix_audit_verify_failure_recorded` metric, a `system.audit_chain_verification_failed` event
  and a `SECURITY` log line, and acting on it is the operator's call
  ([audit-chain-break-runbook.md](audit-chain-break-runbook.md)). Changes committed after the last
  checkpoint are in no witness, so losing only those is not detected this way. The host witness file (`.audit-highwater-witness`) that the server keeps up to date
  exists only for SQLite installs (`wireAuditHighWaterWitness` sets it for `storage.type` `local`
  or `sqlite`, next to the database file). On PostgreSQL, `admin restore` anchors a witness at the
  directory of the first key file, but only a restore writes it: the running server never advances
  it and `accept-loss` does not read it, so it is a restore-time lower bound, not a witness of the
  running trail. Restoring an older snapshot of the whole database puts back every audit row,
  checkpoint and verification state together, so everything agrees with itself, and nothing outside
  the database says the trail went back. `accept-loss` and `admin restore` see such a rollback only
  through `export-checkpoint` files: the configured `audit.anchor_publication.dir` (read by both
  whether or not a flag is given), a directory of them passed with `--anchor-dir` on either, or
  `--anchor` on `accept-loss`.
  - You see: nothing. `audit verify` reports `VALID` on a rolled-back database.
  - Detected today: a changed, inserted, deleted or reordered event that is still in the database;
    a cut of the newest events while any checkpoint, high-water mark or verification-state trace of
    them survives; a whole-database restore that a server which kept running through it meets at
    its next verification (it records the failure, and restarted servers then read `BROKEN`); a
    rollback to any point before an `admin audit export-checkpoint` file you kept off the host,
    checked with `admin verify-audit --anchor <file> --checkpoint-key-file <key>`; in `admin audit
    accept-loss`, a cut of rows that an `export-checkpoint` file in the configured directory or a
    directory passed with `--anchor-dir` certifies (the plan refuses until the cut head is named,
    naming the file); in `admin restore`, an archive behind the newest anchor in those directories
    (refused without `--allow-rollback`, naming the file).
  - Not detected today without `audit.anchor_publication.dir`: the restore of the whole database to
    an earlier consistent point while no server runs (stop, restore, start), by `audit verify`,
    `audit verify --full` or `admin verify-audit`, with or without the checkpoint key; the next checkpoint then certifies the
    shorter trail. Events written after the newest exported anchor are not covered by it.
  - Data or access: revocations, role changes and secret changes made after the restore point are
    undone with the trail, and nothing in the database shows it; the guarantee that the audit
    trail cannot be rolled back without notice does not hold on PostgreSQL.
  - Workaround: set `audit.anchor_publication.dir` to a directory on another volume than the
    database (one shared directory for several replicas, a persistent volume on Kubernetes) and
    copy it off the host or onto write-once media (a snapshot of the database volume must not also
    roll the anchors back); restrict who can restore or overwrite the PostgreSQL database. Without
    the key, run `admin audit export-checkpoint` on a schedule into such a directory instead; the table in
    [audit-chain-break-runbook.md](audit-chain-break-runbook.md) section 8 ("Whole-trail
    rollback") lists what is and is not detected.
  - Tracked: [#5016](https://github.com/keyorixhq/keyorix/issues/5016). Fix trigger: ADR-127
    implementation steps 1-5 shipped (Andrei, 2026-12-02: SQLite-only until the PostgreSQL witness
    had an ADR on where it lives). The design is
    [ADR-127](../adr-127-published-audit-anchors-rollback-detection.md) (Accepted 2026-12-03,
    merged by [#5028](https://github.com/keyorixhq/keyorix/pull/5028)): the server publishes every checkpoint as an `export-checkpoint` file into a
    configured directory and reads the newest back (its option (b); a witness file overwritten in
    place, option (a), was rejected). How `admin restore` and `accept-loss` read those anchors,
    built before publication, is [ADR-129](../adr-129-postgres-audit-witness-restore-accept-loss.md)
    (option (b) accepted 2026-12-06). **Built:** `admin audit accept-loss --anchor-dir <dir>` and
    `admin restore --anchor-dir <dir>` (both repeatable), ADR-129 §5.2-§5.4; since
    [#5249](https://github.com/keyorixhq/keyorix/issues/5249) also the configuration key
    `audit.anchor_publication.dir`, publication by the server (ADR-127 step 2), the server's read at
    start and on full verification (step 3), `admin verify-audit --anchor-dir` (step 4) and the
    Amendment 1 A1.4 enable marker. **Helm:** the chart value `audit.anchorPublication.enabled`
    (default `false`) renders a dedicated PersistentVolumeClaim `<release>-keyorix-server-anchors`
    (or uses `audit.anchorPublication.existingClaim`), mounts it at `audit.anchorPublication.mountPath`
    (default `/app/anchors`) and sets `audit.anchor_publication.dir` to it; the render fails when the
    claim would be the database's or the keys volume
    ([#5255](https://github.com/keyorixhq/keyorix/issues/5255), `deploy/helm/keyorix/values.yaml`).
  - Today: on PostgreSQL `accept-loss` reads the configured `audit.anchor_publication.dir` whether
    or not `--anchor-dir` is given, the directories you pass with `--anchor-dir` (a flag adds a
    directory, it never replaces the configured one; fill them with scheduled `admin audit
    export-checkpoint --output <dir>/<new name>.json` runs; one directory per replica, each passed)
    and any file you pass with `--anchor`; `admin restore` reads the witness earlier restores left
    beside the key files, the configured directory and the directories you pass with
    `--anchor-dir`, authenticating each anchor with the archive's own checkpoint key (an anchor
    signed under a later key epoch, after `rotate-kek`, is listed and not counted). Both refuse,
    writing nothing, a configured directory that is missing or unreadable, an `--anchor-dir` given
    as an empty path, and a configured directory with no anchor while the trail (for `restore`, the
    archive's) carries `system.audit_anchor_publication_enabled`. Since 2027-01-01 they also refuse a
    configured directory whose files are all signed under another key version or are not anchors,
    under the same publication fact, except right after a checkpoint key change while the files are
    under the replaced key, and except a seal record that fails its signature (refused with that reason). After `admin restore
    --allow-rollback` behind the anchors, the server reads `BROKEN` and `accept-loss
    --first-broken-id <the anchor's head id>` seals exactly the events the anchor certified
    beyond the archive, however many rows were written since the restore: the restore moves the
    `audit_events` id past the highest head the archive, the witness, the anchors or the replaced
    database know, so the lost ids stay vacant and no new row takes the anchor's head id
    (`TestRollbackRestore_AnchorHeadIDKeptVacant_AcceptLossSealsExactLoss`). Without
    `audit.anchor_publication.dir`, `audit verify` sees a rollback only through a running server,
    and `admin verify-audit` only through `--anchor` or `--anchor-dir`. Events written after the
    newest export are not covered.
  - With anchor publication on (`audit.anchor_publication.dir`, ADR-127 §5 and A1.4): every
    checkpoint is also written into the directory as an `export-checkpoint` file (a failed write
    is logged as `SECURITY` and never fails the checkpoint). At start the server refuses a missing
    or unreadable directory, publishes a catch-up anchor for the newest checkpoint and records
    `system.audit_anchor_publication_enabled` once. A start or full verification that finds the
    trail behind the newest anchor that authenticates, or a different event at that anchor's
    head, reads `BROKEN`, and the server then refuses to checkpoint. So does an anchor signed under
    the current key and a seal list the database does not hold (the database was restored to a copy
    from before an `accept-loss` or `repair-row`). If publication has been on (the marker is in the trail, or, after a
    retention purge removed it, the signed retention anchor carries its id) and the directory holds no anchor,
    the verdict is `BROKEN` ("anchor publication has been on since audit event #N") and nothing is published into
    the empty directory until an anchor is copied back. The same holds when the directory holds files but none
    authenticates under the current key (since 2026-12-26), except right after a checkpoint key change while the
    files are signed under the replaced key: that reads `not_proven` until the newest checkpoint is re-published.
    An unreadable directory reads `not_proven`, and so does an anchor under an earlier key that names an event
    the database lacks or holds with another hash. Offline, `admin verify-audit --anchor-dir <dir>
    --checkpoint-key-file <key>` checks the same directory with every server stopped. Not covered:
    events written after the newest checkpoint; a snapshot that rolls back the directory together
    with the database (same volume or whole host, A1.3 row 1); with a local directory per replica,
    a rollback to a point between two replicas' newest anchors is caught only by the replica that
    holds the newer one (A1.3 row 2); a pod-local directory is lost with the pod (A1.3 row 3;
    on Helm, `audit.anchorPublication.enabled=true` gives the directory its own claim, which is off
    by default); with the key unset, `admin validate --posture` says "audit anchor publication is off".
  - Several replicas (ADR-127 Amendment 1 A1.3, ADR-129 §5.5): the admin commands run on one host
    with every server stopped and do not fetch other hosts' files. With one shared directory (NFS,
    RWX volume, or a sync job into one place) that host sees every anchor. With a local directory
    per replica, copy each replica's directory to the host and pass every one with `--anchor-dir`;
    the newest anchor of all counts (`TestAcceptLoss_AnchorDirs_TwoReplicaDirsNewestWins`). A set
    that is not collected in full gives a lower reference, so a rollback to a point between two
    replicas' newest anchors can go unnoticed, but it never causes a false refusal. A pod-local
    path (Kubernetes `emptyDir`) holds nothing after a pod restart: use a persistent volume.
  - Proof: `TestRollbackProof_WholeSnapshotRestored_UndetectedOnBox_AnchorCatches` (offline and
    restarted-server verdicts `VALID`, the anchor taken after the snapshot point `BROKEN`),
    `TestRollbackProof_WholeSnapshotRestored_UnderRunningServer_Detected` and
    `TestTruncationProof_Case6_CutBelowMarkerAndAllSignedStateErased_LimitAndAnchor`, all in
    `internal/auditverify`, on SQLite and PostgreSQL. The first two were added by #5028 (now on
    `main`); run at `dc3955cea` with that PR's file they pass on both backends. `accept-loss
    --anchor-dir`: the `TestAcceptLoss_AnchorDir*` tests in `server/admin` on SQLite and
    PostgreSQL, and step 6 of `scripts/drills/accept-loss.sh` with `DRILL_BACKEND=postgres`.
    The configured directory without a flag: `TestAcceptLoss_ConfiguredAnchorDir_*`,
    `TestAdminRestore_ConfiguredAnchorDir_*` and
    `TestRollbackRestore_ServerReadsBrokenUntilAcceptLoss` in `server/admin`, on SQLite and
    PostgreSQL.
    `admin restore --anchor-dir`: `TestAdminRestore_Postgres_OlderThanNewestAnchor_Refused`,
    `TestAdminRestore_AnchorDir_MaxOfAllReferences`,
    `TestAdminRestore_AllowRollback_LeavesAnchorsAndPrintsAcceptLossHint` and
    `TestAdminRestore_AnchorDir_FailClosedCases` in `server/admin`, on SQLite and PostgreSQL; the
    container drill leg is pending the e2e VM. Anchor publication:
    `TestRollbackProof_WholeSnapshotRestored_DetectedWithAnchorDir`,
    `TestRollbackProof_WholeSnapshotRestoredThenReplayed_DetectedWithAnchorDir`,
    `TestAnchorRead_MarkerWithoutAnchors_Broken`, `TestAnchorEnable_PreExistingTrail_CatchUpAndMarkerOnce`
    `TestAnchorPublish_FailureNeverFailsCheckpoint` and `TestAnchorDir_SnapshotRollback_Broken`
    (the `--anchor-dir` reader) in `internal/auditverify`, on SQLite and PostgreSQL; the
    `admin verify-audit --anchor-dir` command end to end:
    `TestVerifyAudit_AnchorDir_WholeFileRollback_Broken` in `server/admin` (SQLite file).
- **An older binary's `encryption rotate --confirm` still succeeds against a newer database.** The
  database's schema-epoch check stops an older server and `admin migrate`, but not the rotation
  command: a v0.96.x `keyorix-server admin encryption rotate --confirm` against a v0.97 database
  exits 0 with `DEK rotated successfully`, writes no audit event, and leaves the key-set manifest
  and the DEK epoch out of step, so the current servers then refuse to start.
  - You see: on the older binary, `note: could not record this action to the audit chain` after the
    success line; later `key file consistency: key material does not match the key-set manifest`
    or `refusing to start: this server's DEK is not the DEK the database is encrypted under`.
  - Data or access: replicas with the old key set cannot read the swept rows; if one of them writes
    after the rotation, only restoring the pre-rotation archive recovers.
  - Workaround: rotate only with the same version as the running servers (check `keyorix-server
    admin version`). If it happened, follow the "Rotated with an older admin binary" row of the
    failure table in [key-rotation-runbook.md](key-rotation-runbook.md).
  - Tracked: [key-rotation-runbook.md](key-rotation-runbook.md) section 2, step 7, and
    [pg-pilot-proof.md](../operations/pg-pilot-proof.md) section 5.2. Fix trigger: none set; a
    released v0.96.x binary cannot be changed.
  - Proof: `scripts/pg-migration-proof/older-binary.sh` prints `5.1 KNOWN` (the older rotation was
    not refused), `5.2 PASS` (the current server is refused on the manifest) and `5.3 KNOWN`
    (the old key set starts and cannot read); re-run 2026-12-04 at `dc3955cea` on PostgreSQL with
    `keyorix-server` built from the `v0.96.3` tag as the older binary: `10 step(s), 0 failed`.

## Emergency access

- **Break-glass degraded mode was never captured against a failing audit log.** Activation, list
  and revoke are covered by `TestBreakGlass_ActivateListRevoke`; the degraded-mode and
  last-resort sections of [break-glass-runbook.md](break-glass-runbook.md) were never captured
  against a failing audit log. Break-glass is off by default (`break_glass.enabled`).
  - Tracked: [pilot-runbook-gaps.md](pilot-runbook-gaps.md) row 3. Fix trigger: none set.

## Sign-in and sessions

- **Passkey (WebAuthn) sign-in is not available in the CLI or the web UI.** Passkeys are a
  server API only, off by default (`webauthn.enabled`); no shipped client completes the
  ceremony. An account whose only second factor is a passkey cannot sign in with
  `keyorix login` or in the web UI.
  - You see: `this account's only second factor is a WebAuthn passkey, and passkey sign-in is
    not available yet` (`cli/cmd/login.go`).
  - Data or access: access only; the account is not locked and nothing is exposed.
  - Workaround: use an existing personal access token (`KEYORIX_TOKEN`), or have an
    administrator reset the account's second factor (`keyorix mfa-reset`, or on the server
    host `keyorix-server admin reset-mfa`; see [lost-totp-runbook.md](lost-totp-runbook.md)),
    then enrol an authenticator app at the next sign-in.
  - Tracked: ADR-036, "Deferred". Fix trigger: none set.
- **WebAuthn policy is fixed.** The only settings are `webauthn.rp_id`, `rp_display_name` and
  `rp_origins`. There is no "remember this device" skip, no per-credential user-verification
  policy and no attestation-format allowlist.
  - Data or access: none; these are missing options, not a weaker check.
  - Tracked: ADR-036, "Deferred". Fix trigger: none set.
- **Suspending, deleting or removing a user from a project does not revoke the leases and
  machine tokens that user issued.** Dynamic-secret leases stay valid on their targets until
  they expire, and machine tokens keep authenticating as their machine identity. This is
  deliberate (FABLE-INFOSEC-AUTHZ-1 decision D-B (a)): an automatic revoke could break a
  workload someone started on purpose.
  - You see: the items in `GET /api/v1/users/{id}/issued-credentials` (or the project-member
    and machine-identity variants), each with the route that revokes it.
  - Data or access: until revoked, whoever holds the credential or token keeps its access.
    Leases issued before schema epoch 17 and machine tokens issued before epoch 18 have no
    recorded issuer and are not listed.
  - Workaround: follow [offboarding.md](offboarding.md) as part of the leaver process.
  - Tracked: INFOSEC-LEASE-HOLDER-1 (the view); an automatic revoke option (D-B (b)) is not
    decided. Fix trigger: none set.
- **If revoking an account's sessions or tokens keeps failing, the account stays blocked but
  the leftover rows stay in storage.** Suspending or deactivating an account, requiring a
  password reset, reissuing a one-time password and migrating a user to a machine identity sweep
  the account's sessions and personal access tokens inside the same transaction. Each step is
  retried once; a failure that persists never rolls the state change back (a narrowing decision
  is not blocked).
  - You see: a `SECURITY:` line in the server log and an `auth.session_revocation_failed` audit
    event on the account (`INV-CORE-account-state-revocation-errors-reported`).
  - Data or access: the account itself is blocked, and a leftover session is refused while it
    is blocked, but the rows stay in storage. When no per-user cache evictor is wired, the
    cached auth entries are not evicted either (the log line says so).
  - Workaround: the audit event text says "review manually": check the account's sessions and
    tokens before you reactivate it.
  - Tracked: `internal/core/INVARIANTS.d/INV-CORE-account-state-revocation-errors-reported.md`
    ("Not covered"). Fix trigger: none set.
- **An SSO-linked global administrator keeps local sign-in, so disabling them at the IdP does
  not stop it.** Since JIT-OFFB-LOCAL-LOGIN-1 an account whose `external_id` is in the `sso:`
  scheme (JIT-provisioned, or a native account claimed by a verified-email SSO sign-in) is
  refused password, TOTP and passkey sign-in, unless it holds a global administrator role
  (directly or through a group): that exception is the break-glass for an IdP outage (decision
  NA-3 b). Disabling such an administrator at the IdP, or over SCIM (SCIM refuses `sso:`
  accounts), does not stop their local sign-in.
  - You see: a `SECURITY:` line at server startup naming each such administrator (`name (id N)`),
    and the same list as a warning in `admin validate --posture`.
  - Data or access: full administrator access until a Keyorix administrator suspends,
    deactivates or deletes the account. Before JIT-OFFB-LOCAL-LOGIN-1 every claimed native
    account kept its old password this way (verified 2026-12-08 on `main`).
  - Workaround: suspend the administrator in Keyorix as part of the leaver process
    (`keyorix user suspend --id <id>`; see
    [CONFIGURATION.md, "Offboarding an SSO / JIT account"](../CONFIGURATION.md#offboarding-an-sso--jit-account)).
  - Tracked: SCIM-7 in [scim-and-sso-accounts.md](../security/threat-models/scim-and-sso-accounts.md),
    `internal/core/INVARIANTS.d/INV-CORE-sso-account-no-local-login.md`; design in
    [jit-offboarding.md](../design/jit-offboarding.md) (§1 group 3, F3, NA-3 b). Fix trigger:
    none set (the exception is by decision).
- **A local administrator cannot be linked to an SSO identity by its email.** Since
  INFOSEC-SSO-ADMIN-LINK-1 a first SSO sign-in whose verified email (OIDC `email_verified`, SAML
  with `TrustAssertedEmail`) matches a local account that has never signed in through SSO is
  refused when that account holds an administrator-tier role at the global scope, directly or
  through a group: an admin-bypass role, a canonical admin role, or a role with `roles.assign`.
  Otherwise anyone who can edit users at the IdP could take the account over, without its local
  MFA. Keyorix has no way to link an SSO identity from a signed-in local session.
  - You see: the sign-in page says "no Keyorix account matches this SSO identity"; the server
    log has a `SECURITY:` line and the audit log an `auth.sso_link_admin_refused` event naming
    the account id and the provider.
  - Data or access: none lost; the administrator keeps local sign-in. An account an SSO sign-in
    linked before the upgrade keeps signing in through SSO.
  - Workaround: give the administrator's IdP user a different email, let it sign in as its own
    account (auto-provisioning or SCIM), and grant that account the role in Keyorix. Keep the
    local account as the break-glass.
  - Tracked: `internal/core/INVARIANTS.d/INV-CORE-sso-email-link-refuses-admin-tier.md`. Fix
    trigger: a linking flow from a signed-in local session.
- **Ending a user's session at the IdP does not end their Keyorix session.** Keyorix keeps no IdP
  token or session id (only the `id_token` of the code exchange is read, without
  `offline_access`) and has no back-channel logout, single logout or CAEP receiver. This holds for
  OIDC and SAML, and for SCIM-managed and `sso:` accounts alike: a user who logs out at the IdP,
  or whose IdP session an administrator kills, stays signed in to Keyorix.
  - You see: nothing; the Keyorix session and any PAT keep working.
  - Data or access: until the session reaches its ceiling, `session.absolute_ttl` (12h after
    login by default; with `"0"` a session refreshes indefinitely). For a SCIM-managed
    account a SCIM deactivate or delete still ends it at once; for an `sso:` account only a
    Keyorix administrator can.
  - Workaround: lower `session.absolute_ttl` (install-wide, sessions only; there is no SSO-only key
    yet) and disable leavers in Keyorix.
  - Tracked: SCIM-7 and BACKLOG `JIT-OFFBOARDING-GAP`; design in
    [jit-offboarding.md](../design/jit-offboarding.md) (§2a row E5; option (b) back-channel logout,
    follow-up F4 `JIT-OFFB-BCL-1`, only if a pilot IdP sends it; the IdP-login-age bound F1
    `JIT-OFFB-FRESHNESS-1` bounds sessions without an IdP signal). Fix trigger: none set.
- **After the upgrade to schema epoch 14, your IdP gets `404 group not found` for every group it
  created earlier, until you adopt that group.** SCIM group endpoints act only on groups the SCIM
  create path made (`groups.scim_managed`, #5370, #5363). The upgrade adds the column with
  default `false` and sets it for no existing group: it does not infer ownership from the audit
  log, whose rows can be missing (`TestGroupSCIMManaged_UpgradeLeavesEveryGroupNative` in
  `internal/storage/group_scim_managed_upgrade_test.go`). Restoring a backup taken before the
  upgrade has the same result: a group in an archive without the field restores as native
  (`TestLoadArchive_GroupsWithoutSCIMManagedRestoreNative`, `internal/backupfmt/loader_group_scim_managed_test.go`).
  - You see: on the IdP side, a failed sync of an existing group (read, rename, member change or
    delete) with `404` and the SCIM detail `group not found`
    (`classifySCIMError` in `server/http/handlers/scim_errors.go`). A native group is absent from `GET /scim/v2/Groups`
    and from its count. If the IdP then tries to create the group again it gets `409`, because the
    name is taken, and nothing is renamed or deleted
    (`TestSCIM_GroupNameOfNativeGroup_Is409AndNativeUntouched`, `server/http/handlers/scim_group_name_collision_test.go`).
    The answer is byte for byte the answer for an id that does not exist
    (`TestSCIM_GroupOwnershipMatrix`, `server/http/handlers/scim_group_ownership_matrix_test.go`),
    so there is nothing to find in the server log or the audit trail; you notice it at the IdP.
  - Data or access: no data changes and no access widens (a native group is what SCIM can no
    longer touch). The IdP's changes to those groups, including membership changes, are not
    applied until you adopt them.
  - Workaround (adopt a group): list the candidates with
    `SELECT id, event_time, description FROM audit_events WHERE event_type = 'scim.group_provisioned' ORDER BY event_time;`
    (the description holds the group id and name; a row is a hint, not proof, because the group may
    have been taken over by hand since). Decide which groups the IdP owns, stop the server, run
    `UPDATE groups SET scim_managed = true WHERE id = <group id>;` for each, and start the server.
    The IdP then manages that group's name, the members SCIM provisioned, and its deletion; members
    added natively are never touched by SCIM. Adopting hands the IdP the power to rename and delete
    the group, so adopt only groups the IdP should own; `scim_managed = false` hands one back.
    There is no CLI or API command for this; the SQL in
    [UPGRADING.md section 6zzzzzy](../UPGRADING.md)
    is the supported path.
  - Rolling upgrade: the floor stays 3 by design (`minCompatibleSchemaEpoch`,
    `internal/storage/factory_schema_epoch.go:138-143`). Until every replica runs epoch 14, a
    replica still on epoch 13 ignores the column and lets SCIM read, rename and delete native
    groups as it always did (never more than before). A group an epoch-13 replica creates through
    SCIM is written without the column, so it is native: adopt it too once all replicas are on
    epoch 14. The narrowing applies once the last epoch-13 replica is gone.
  - Tracked: #5370, #5363 (SCIM-GROUP-OWNERSHIP-3). Fix trigger: none set (ownership is never guessed).

## Brute-force protection

- **The per-IP login limit does not stop a many-IP attack by itself.** One IP is throttled
  across all replicas once its failed attempts reach the budget (ADR-040), so a distributed
  attack is bounded per IP, not as a whole. What bounds it per account is the account lockout
  (`internal/core/login_lockout.go`: after `MaxAttempts` failed password logins within a
  window, the account locks for an exponentially backing-off cooldown, and a correct password
  is refused while the lock is active).
  - You see: logins from the limited IP refused; a locked account refusing even the right
    password.
  - Data or access: a many-IP attack against one account can lock that account out until the
    cooldown ends or an admin unlocks it; no data is exposed by this.
  - Workaround: enforce request-rate limiting at your load balancer, API gateway or WAF, as
    ADR-040 advises. There is no CAPTCHA challenge on sign-in: no CAPTCHA code exists in the
    Go, web or Helm sources (`rg -i captcha` finds nothing outside the docs).
  - Tracked: ADR-040, "Deferred" (its per-account lockout and backoff items have since
    shipped; the CAPTCHA item has not). Fix trigger: none set.

## Monitoring and alerting

- **Anomaly detection cannot be switched off; only the alert push is opt-in.** The scan job
  starts on every server (`server/main.go` `schedulerStarts`, `server/scheduler_anomaly_detection.go`)
  and there is no setting that stops it. `anomaly_alerts.enabled` (default off) only controls
  whether each new anomaly is also pushed to project admins and the audit/SIEM pipeline
  ([CONFIGURATION.md](../CONFIGURATION.md), `anomaly_alerts`).
  - You see: anomalies listed by `keyorix anomalies list` and the API although
    `anomaly_alerts.enabled` is off; `Anomaly detection: first pass in ...` in the server log.
  - Data or access: none; the scan reads secret access logs and writes anomaly alert rows
    (`internal/core/anomaly.go`). It is background load you cannot turn off.
  - Workaround: leave `anomaly_alerts.enabled` off to get no pushed alerts; set `schedule` to a
    longer interval to scan less often.
  - Tracked: ADR-039, "Deferred" (making anomaly detection opt-in). Fix trigger: none set.

## Machine identities

- **A peer token that a machine identity issued before it was suspended or revoked, on a build
  without AUTHN-LINEAGE-TAILS-1/-2, stays valid.** A machine that holds the right to issue tokens
  can mint a token for another machine identity (a peer). Since AUTHN-LINEAGE-TAILS-1 (#5521)
  suspending or revoking the issuer revokes, in the same transaction, every token its credentials
  issued, transitively (`revokeTokensIssuedByMachineOn`, `internal/core/machine_identities.go:333`,
  called at `:291`), and since AUTHN-LINEAGE-TAILS-2 (#5541) the suspension that a project delete
  cascades to does the same (`INV-CORE-machine-suspend-revoke-revokes-issued-peer-tokens`;
  `TestTransitionMachineIdentity_SuspendRevokesIssuedPeerTokens`,
  `TestDeleteProject_RevokesPeerTokensIssuedBySuspendedIdentities`). The fix acts at the moment of
  the transition. It does not look back, and there is no migration or startup sweep: a transition
  that happened on an older build left its peer tokens live, and they are not revoked when you
  upgrade or when you later reactivate or restore the issuer. Nothing checks the issuer's state
  when such a token is used (`issued_by_credential_id` is read only by the revoke sweep,
  `internal/storage/store/local_machine_credentials.go:177`).
  - Who can hold such tokens: (1) an install that ran **v0.97.0** (schema epoch 10), where a
    machine caller could already issue a peer token (`requireMachineCallerMayIssue`,
    `v0.97.0:internal/core/machine_token.go:202`) but the column `issued_by_credential_id` did not
    exist (zero matches in that tag), so those tokens carry no link to their issuer. Not even a
    server with the fix can find them; (2) an install that ran an unreleased build of `main`
    between schema epoch 13 (the column) and #5521. Those tokens have the link, but a suspend or
    revoke on that build did not sweep them. An install that never had a machine mint a token for
    a peer, or never suspended or revoked a machine that did, holds none.
  - You see: nothing. The peer's token authenticates as the peer; the suspended or revoked issuer
    is not named in any refusal.
  - Data or access: the peer keeps whatever access the peer identity itself holds, for as long as
    the token lives. The token cannot exceed the peer's own roles.
  - Workaround: for each machine identity that was suspended or revoked on such a build, find the
    peers it issued for and revoke their tokens. (a) List the issuances:
    `keyorix audit search --action machine_identity.token_issued --actor <issuer machine name>`.
    The row is attributed to the issuer and its description names the peer and its project
    (`TestIssueMachineToken_MachineCallerAuditRowNamesTheCaller`,
    `internal/core/machine_token_issue_audit_attribution_test.go`; wording in `machineEventDescription`,
    `internal/core/machine_identities.go`). (b) For each peer:
    `keyorix machine token list <peer> --project <project>`, then
    `keyorix machine token revoke <peer> <token-id> --project <project>` (add `--force` to skip the
    prompt). Both commands were checked with `keyorix machine token list --help` and
    `keyorix machine token revoke --help`. The list shows ID, NAME, PREFIX, LAST USED, EXPIRES and
    REVOKED only: no issuer and no creation time, so the audit row (its time and the peer's name)
    is what tells you which tokens to treat as issued by the compromised machine. If you cannot tell,
    revoke every non-revoked token of that peer and issue it a new one
    (`keyorix machine token issue`); its consumers then need the new token.
  - Tracked: REVIEW-5541-DEEP-2 LOW-1, PILOT-OPS-DOCS-TAILS-1. Fix trigger: none set (a sweep was
    deliberately not built; the tokens of case (1) could not be found by one).

## Kubernetes operator

- **Removing a workload's grant does not clear the operator's synced copy.** A 403 from
  `GET /api/v1/secrets/value?ref=` without a recognised code is `ErrAccessDenied`, never
  "gone" (#5977): the target Secret is kept, `Ready=False` with reason `KeyorixAccessDenied`,
  and the controller retries. This is deliberate: no 403 proves a revocation, and a WAF, an
  ingress, a proxy or a network rule answers 403 too (decision K8SSYNC-GONE-1-403, the same
  rule as the k8s-sync agent). Workaround: to clear the copy, delete the secret in Keyorix
  (the server's reasoned 404 removes it under `prunePolicy: Delete`), suspend it with *Also
  clear copies synced to Kubernetes clusters*, or delete the `KeyorixSecret`. Not planned to
  change: the server sends no revocation reason a 403 could carry.

## Tenancy

- **Tenant isolation is enforced in the application layer only; there is no database-level
  row-level security (RLS) yet.** ADR-103 is Accepted as a design with no implementation: a
  search of `internal/storage` finds no `ROW LEVEL SECURITY` policy, no `app.current_tenant`
  setting and no migrator role (`internal/storage/INVARIANTS.md`, INV-STORAGE-31).
  - You see: nothing; every query is scoped by the application.
  - Data or access: a defect in application scoping is not caught a second time by the
    database.
  - Workaround: one instance per tenant that must be isolated from another.
  - Tracked: ADR-103 (status section). Fix trigger (Andrei, 2026-11-28): a multi-tenant
    deployment model is sold, or an auditor or customer requires a database-level tenancy
    layer.

## Releases and support

- **No support period is declared before v1.0.** Releases before v1.0 are development
  releases: no declared support period and no LTS line. Fixes of every severity land on the
  current minor; only Critical and High are backported to the previous minor
  ([SUPPORT.md](../../SUPPORT.md), [SECURITY.md](../../SECURITY.md#supported-versions-pre-10)).
  - Workaround: for Medium and Low fixes, upgrade to the current minor.
  - Tracked: ADR-067. Fix trigger: v1.0, the first LTS.
- **Offline update bundles are not usable with v0.97.0.** The v0.97.0 binaries embed no
  update-signing key, so `keyorix bundle verify` and `bundle import` refuse every
  bundle. v0.97.0 and earlier embed no key and no official bundle exists for them; a later release that embeds one is the first on which this stops applying.
  - Workaround: upgrade an air-gapped install by replacing the binary or image and verifying
    it as in [verifying-releases.md](verifying-releases.md).
  - Tracked: [embedded-keys-caveat.md](../security/embedded-keys-caveat.md) (EMBEDDED-KEY-CAVEAT).
- **The v0.97.0 CLI shows the typed second-factor code.** `mfa activate` and `mfa stepup`
  show the typed code (TOTP, or a recovery code at `mfa stepup`) on screen. Hidden on `main`.
  - Workaround: none in v0.97.0.
  - Tracked: CLI-PROMPT-ECHO-1 (fixed on `main`, not in v0.97.0 or earlier).

## Fixed: no longer limitations

Five cross-replica races (R1.13) were open limitations in earlier lists. On 2026-12-02 all five
issues are closed and their two-replica PostgreSQL tests run on `origin/main`, with no skip. Each
race left a live child row (a share, an ACL grant, a lease, an environment) under a parent that a
concurrent delete had just removed. Each is fixed from the first release that contains
[#2785](https://github.com/keyorixhq/keyorix/pull/2785), **v0.96.0**: the write and a re-read of
the parent `FOR SHARE` now happen in one transaction, and the write rolls back if the parent is
gone (`INV-STORE-21`). If you run v0.95.x or older, upgrade to v0.96.0 or later.

| Issue | Race | Fixed in |
|---|---|---|
| [#2646](https://github.com/keyorixhq/keyorix/issues/2646) | `ShareSecret` vs `DeleteSecret`: a live share on a deleted secret | v0.96.0 |
| [#2647](https://github.com/keyorixhq/keyorix/issues/2647) | `ShareSecretWithGroup` vs `DeleteSecret`: a live group share on a deleted secret | v0.96.0 |
| [#2649](https://github.com/keyorixhq/keyorix/issues/2649) | `GrantSecretACL` vs `DeleteSecret`: an ACL grant on a deleted secret | v0.96.0 for the `DeleteSecret` race; the second variant the issue names, a grant racing `RemoveProjectMember` (#4533), is fixed in v0.97.0 |
| [#2652](https://github.com/keyorixhq/keyorix/issues/2652) | `IssueLease` vs `DeleteProject`: an active, never-revoked credential under a deleted project | v0.96.0 |
| [#2656](https://github.com/keyorixhq/keyorix/issues/2656) | `RestoreEnvironment` vs `DeleteProject`: a live environment under a deleted project | v0.96.0 |

The release is the first tag that contains the fix commit (`git tag --contains`), not the date
the issue was closed (#2646 was closed on 2026-11-20, after v0.96.0 shipped).

**A replica that missed `rotate-kek` is refused at start
([#4992](https://github.com/keyorixhq/keyorix/issues/4992)).** Until the fix, a replica that still had
the key files and passphrase from before `admin encryption rotate-kek` started and served (the DEK
and its epoch did not change), signed a checkpoint and verification state under the old audit key,
and left `audit verify` `BROKEN` on every replica of the new key set with a sticky alarm. Fixed by
[#5040](https://github.com/keyorixhq/keyorix/pull/5040), merged 2026-12-03: the database records a
KEK epoch and a server on another KEK refuses to start. **It is on `main`, not in v0.97.0 or earlier**:
`git tag --contains 6069a6524` does not list v0.97.0 or any tag before it. On v0.97.0
and older the old behaviour stands; the workaround there is to copy the new key files and the new
passphrase to **every** replica before any of them starts, and to delete the old ones. The refusal
text and the operator step are in [key-rotation-runbook.md](key-rotation-runbook.md) section 6.3.
Proof, run on `main` at `dc3955cea` on 2026-12-04: `TestKEKEpoch_SQLiteRolledBackKeyDirRefusedAfterRotateKEK`
and `TestKEKEpoch_StaleReplicaRefusedAfterRotateKEK_Postgres` (`server`, the second against
PostgreSQL, not skipped), and `scripts/pg-migration-proof/multireplica.sh` steps 5.1 and 5.2 (a
second process on the pre-`rotate-kek` key files and old passphrase refused; `audit verify --full`
on the other replica `VALID`), `26 step(s), 0 failed`.

**No restart after a break caused by a modified row ([#4824](https://github.com/keyorixhq/keyorix/issues/4824)).**
`admin audit accept-loss` seals only rows that are gone, so a modified row left the chain `BROKEN`
and refused every checkpoint. `keyorix-server admin audit repair-row` (offline, master passphrase
plus recovery key, two different names) now puts a modified row back from a copy whose canonical
hash equals the hash a signed artifact certified, keeps the modified bytes in a signed repair
record, and checkpoints resume. The chain then reads `REPAIRED` (`verify-audit` exit 5), never
valid ([audit-chain-break-runbook.md](audit-chain-break-runbook.md) section 7, option 4). **It is on
`main`, not in v0.97.0 or earlier.** A modified row with no surviving original copy, or no signed
artifact certifying its original hash, still stays `BROKEN`; a restart of the chain with a signed
break marker for that case is [ADR-134](../adr-134-audit-segment-restart.md) (accepted
2026-12-22). **Built on `main`, not in v0.97.0 or earlier: `admin audit restart-chain` (offline; without
`--confirm` it plans and writes nothing, `--confirm --plan <digest>` writes the restart, `--resume-seal
<digest>` completes one that stopped part way), the `RESTARTED` verdict (`verify-audit` exit 7), the
online status `restarted`, the `kind="restart"` seal-record metric label and the D7 notice (next
paragraph). `keyorix audit verify` prints `RESTARTED` but exits 1, not 7 (the CLI's codes stop at 6).
The server mints the audit deployment id on the first start at which the trail verifies (#6065), so
the plan step accepts a trail bound at such a start; a trail that was broken before it was ever
bound is refused ("the trail is not bound to a deployment id", runbook section 7, option 5). The drill `scripts/drills/restart-chain.sh` exists; no passing run of it is
recorded here yet.** So in a release without these,
such a chain still reads `BROKEN`. Once a restart exists: the deployment is never valid
again and cannot run an older binary (it reads the chain `BROKEN`); the two names in the record
are typed, not authenticated. The recovery key and the two names are **not** two-person
control: `admin recovery-key rotate` asks for neither the old key nor the passphrase, so one person
with the passphrase and a shell on the host can rotate the key and repair alone with two typed
names. Custody is one secret, the passphrase. A rotation shows afterwards as an
`admin.recovery_key.rotated` event ("now generation N") in the chain. Proof: `TestRepairRow_Command_NothingWithoutConfirmThenRepaired`
and `TestRepairRow_OriginalSources` (`server/admin`) and `TestRepairRow_CrashAtEachStep_ReadsBrokenThenResumes`
(`internal/core`), each on SQLite and PostgreSQL, and `scripts/drills/repair-row.sh`.

**A restarted chain's notice is on the audit list, search, exports, the web page, `keyorix audit logs|search|export`, gRPC `GetAuditLogs` and `StreamAuditLogs` and the evidence pack only.**
One notice per response names the closed, broken segments ([audit-chain-break-runbook.md](audit-chain-break-runbook.md) section 3e); there is no per-row flag. On the gRPC stream it is a response header sent once before the first event, so a client that reads only the messages does not see it. It is not in SIEM delivery, the secret audit trail (`GET /api/v1/secrets/{id}/audit`), project activity, the RBAC audit log (REST or gRPC) or the dashboard activity feed, which return the same rows without it. A `# <notice>` first line in `audit/export.csv` breaks a parser that expects the header on line 1. The evidence pack names the closed segments but does not carry the restart records themselves (`seals[]`). Only `admin audit restart-chain --confirm` writes a restart record, and it is not in v0.97.0 or earlier, so no response of those releases carries the notice.
