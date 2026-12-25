## Audit segment restart: schema epoch 16; stop every older replica first

This release raises the schema epoch and its compatibility floor to 16. Nothing in the
schema changes. The floor exists because of `admin audit restart-chain` (ADR-134): a
binary at schema epoch 15 reads a restarted chain's seal record as malformed. If such a
binary ran after a restart, its first checkpoint or verification tick would save a
discontinuity into the verification state that all replicas share, and every replica,
upgraded ones included, would read the chain BROKEN for good (#6027 F5).

- **From v0.97.0 or earlier:** nothing new. The floor-15 procedure in the note "Audit hash
  version 3" already stops every old replica before the first server of this release
  starts. No released binary is at epoch 15.
- **From a build at schema epoch 15** (a `main` build with audit hash version 3, before this
  release): stop every server, scale the deployment to zero, then start this release. Once
  a server or an admin command of this release has opened the database, an epoch-15
  binary refuses to start, with `minimum compatible schema epoch of 16` and `binary's
  schema epoch 15` in the error. On Helm, a pod of the old
  ReplicaSet that restarts goes into a crash loop on that error. Finish the rollout. Do
  not roll back the image.

**Rolling update across a restart-chain release, in order:**

1. Take a backup with the old version (`keyorix-server admin backup --output <path>`).
2. Stop every server. `restart-chain` takes the exclusive database lock, so it refuses
   while any server, old or new, is running.
3. Install this release on every host, together with `keyorix-auditverify` and the
   `keyorix` CLI. Older ones read a restarted chain BROKEN.
4. Run `keyorix-server admin audit restart-chain` (plan), then `--confirm`, with this
   release. Its first step migrates the database, which records floor 16.
5. Start the servers, all on this release.

**What each state looks like:**

| State | What you see |
|---|---|
| Upgraded replica after a complete restart | `GET /api/v1/audit/verify` status `restarted`. `keyorix-server admin verify-audit` prints RESTARTED (exit 7). |
| Epoch-15 binary started after this release opened the database | The binary does not start. The error is the floor refusal above. Nothing is written to the database. |
| Restart interrupted before it finished | BROKEN, with `is unfinished: run admin audit restart-chain --resume-seal <digest>`. Run that command with this release. |
| An epoch-15 binary ran after a restart (only possible with an earlier `main` build of the restart, which lacked this floor) | Every replica reads BROKEN with `audit verification state discontinuity (seal record) ... the audit_seals record is malformed`. A tick or a full verification does not clear it, and `accept-loss` cannot accept it (audit chain break runbook). Restoring the backup from step 1 returns the database to its state before the restart; rows written since are lost. |

**Rollback.** Once a server or admin command of this release has opened a database, every
binary below schema epoch 16 refuses to start on it, and that cannot be undone in place.
To go back, restore the backup from step 1 and run the old version on it.
