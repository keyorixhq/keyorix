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
lost with the pod: the server refuses to start with the directory on an
`emptyDir` volume (found from `/proc/self/mountinfo`) or on an anonymous
Docker volume (`docker run -v /path`); use a PersistentVolumeClaim or a host
bind mount. Every replica uses the same shared directory: a replica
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

**Sizing and retention.** The server only adds files to this directory;
pruning it is the operator's job.

- *How many.* A file is written when a checkpoint certifies a count, head and
  signature that have no file yet. At the default `audit_checkpoints.schedule`
  (24h) that is at most one file a day, so at most 365 a year; a tick over a
  trail with no new events writes none (measured: five such ticks added no
  file). An on-demand `POST /api/v1/audit/checkpoint`, a key transition, a
  seal repair and the catch-up at a first start can each add one more. A
  shorter schedule multiplies it: 1h is at most 8,760 files a year.
- *How big.* Each file is the `export-checkpoint` JSON, about 230 bytes
  without an external timestamp notary. Measured once, on one machine (macOS,
  SQLite, a test harness, 30 checkpoints, no notary; not a benchmark): 232 to
  234 bytes a file, and `du` reported 4 KiB a file (120 KiB for 30). By
  arithmetic from that: a year at 24h is about 85 KB of content and about 1.4
  MiB on a file system with 4 KiB blocks; a year at 1h is about 2 MB of
  content and about 34 MiB in blocks. With a notary configured the receipt is
  part of the file and the files are larger; that was not measured. The
  count matters more than the bytes: start and every full verification read
  every file, and a full verification does one point lookup in the database
  per file that authenticates. A read gives up after 10 seconds without
  progress (a hung mount: the listing or one file does not come back) or
  after 5 minutes in total; past either the start is refused and `audit
  verify` reports `not_proven`. Prune before a read of the whole directory
  nears 5 minutes on your mount.
- *What is safe to delete.* Only files older than the oldest backup you still
  intend to restore, and only after a copy is somewhere off the host. A
  restored backup holds the head rows those files certify, so they add
  nothing for it.
- *What is not.* The newest file (it sets the certified count; deleting it
  silently widens the window to the previous checkpoint), anything newer than
  the oldest backup you still intend to restore (restoring that backup to a
  trail shorter than an anchor is exactly what the anchor is there to catch),
  and all of them (an empty directory reads BROKEN once the marker event
  exists). The server does not notice a deleted file.
- *Check before you delete.* List the candidates first, for example
  `find /var/lib/keyorix-anchors -name 'anchor-*.json' -mtime +400 -print`
  (`-mtime` is the publication time only while the files were not copied
  with new timestamps), compare with the date of your oldest backup, then
  remove exactly the names you listed.
- *Write-once copy.* ADR-127 option (b+) is the operator's own copy of the
  directory to write-once media or an S3 Object Lock bucket
  (`lock_mode: compliance`); a copy that cannot be removed within its
  retention survives a rollback of the host and of this directory together.
  The server does not upload (ADR-127 step 6 is not built): run the copy from
  a sync job, and let that copy, not this directory, hold the long history
  while this directory is pruned.

**Behaviour you may see.**

- A checkpoint written by a key transition or a seal repair leaves the marker
  event `system.audit_anchor_publication_enabled` to the next ordinary
  checkpoint or the next start. Until it is written, an emptied directory is
  not yet reported BROKEN.
- Several replicas started together on one database against one shared
  directory may each write one marker event. Harmless: the trail then holds
  more than one.
- With an external timestamp notary configured, a checkpoint over a trail that
  has not changed since the last one gets a new receipt, so its anchor file has
  the same name and different bytes. The server leaves the first file as it is,
  logs `exists with other content`, counts one
  `keyorix_audit_anchor_publication_failures_total`, and `audit verify` reads
  `not_proven` until the next checkpoint over new events publishes. Seen in a
  test with a stand-in notary; not seen against a real timestamp authority.
