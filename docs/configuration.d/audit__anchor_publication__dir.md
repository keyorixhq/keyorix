### Published audit anchors (`audit.anchor_publication.dir`)

`audit.anchor_publication.dir` (ADR-127 §5 and Amendment 1) is a directory
outside the database where the server publishes every signed audit checkpoint
as an `export-checkpoint` file, and from which it reads the newest one back at
start and at the start of every full verification. With it set, a rollback of
the whole audit trail (a database snapshot, PITR or file copy restored while no
server runs) reads BROKEN on the next start, in `audit verify` and in
`admin verify-audit --anchor-dir`, without anyone scheduling
`admin audit export-checkpoint`.

```yaml
audit:
  anchor_publication:
    dir: /var/lib/keyorix-anchors
```

An absolute path; default empty (off). The directory must already exist: the
server never creates it, so an unmounted volume is not written underneath. Put
it on storage the database's backups and snapshots do not restore together
with the database (another volume, an NFS/RWX mount shared by every replica, or
a path a sync job copies off the host); a directory inside the database's own
snapshot set proves nothing. On Kubernetes a pod-local path or `emptyDir` is
lost with the pod. Every replica uses the same shared directory: a replica
started with its own empty directory after another replica recorded the
marker event below reads BROKEN and publishes nothing. Separate per-host
directories are for offline checks only (copy each and pass each with
`admin verify-audit --anchor-dir`).

- Files are named `anchor-<chained_events>-<head_id>-<12 hex of signature>.json`,
  created exclusively with mode `0600` and synced; a file is never overwritten,
  renamed or deleted by the server. Every file is read: the newest anchor that
  authenticates sets the certified count, and every anchor that authenticates
  has its head row checked, so removing older files weakens the detection of
  a rolled-back trail that was written again. Copy files off the host before
  removing any.
- An anchor signed under the current checkpoint key but under a seal list the
  database does not hold (published after an `admin audit accept-loss` or
  `repair-row` the restored database does not have) reads BROKEN: the trail
  was rolled back past an accepted loss, or the file was altered. The server
  then refuses to write a checkpoint over that trail and publishes nothing.
  Anchors from before a later accepted loss are not counted.
- A configured directory that is missing, not a directory or unreadable at
  start refuses the start. A directory the server cannot write into at start is
  a start-up warning, not a refusal.
- A failed publication (full disk, a volume unmounted after the start,
  permissions) never refuses audit writes or secret operations: the checkpoint
  stands, the failure is logged and counted
  (`keyorix_audit_anchor_publication_failures_total`), and `audit verify`
  reports `not_proven` ("the newest checkpoint was not published since
  <time>") until a publication succeeds.
- The first start with the key set publishes a catch-up anchor for the newest
  existing checkpoint and then writes a `system.audit_anchor_publication_enabled`
  audit event; a later start writes neither again. On a trail with no
  checkpoint yet, the event follows the first published anchor. From then on an
  empty directory reads BROKEN (the anchors were removed, or the wrong directory
  is mounted), and the server publishes nothing into it while it does, so the
  evidence survives restarts. After checking the trail offline, copy an
  off-host anchor or an `admin audit export-checkpoint` file into it.
- On PostgreSQL with the key unset, `admin validate --posture` prints an
  informational line that a whole-trail rollback is not detected.
- Config file only. A change between two starts is audited by the settings diff.
