# Key rotation runbook: what to run, what to verify, how to go back, what not to do

[j6-key-rotation.md](j6-key-rotation.md) is the step-by-step with the expected output of each
command, including the several-replicas procedure. This runbook is the operator's wrapper
around it: pick the right rotation, the preflight, the checks afterwards, rollback, and the
mistakes that cost data. Every command below was checked against the cobra definitions of
`keyorix-server admin` and `keyorix` in this repository, and the sample output in this runbook and in
[j6](j6-key-rotation.md) was captured on `deb388fb3`, 2026-11-22, native (SQLite and PostgreSQL,
binaries built from that commit). Where a block says it is captured, version numbers, fingerprints,
hashes, paths and times differ on your install.

## 1. Which rotation

| You need to... | Run | What changes | What does not |
|---|---|---|---|
| Replace the key that encrypts the data (suspected DEK exposure, policy) | `admin encryption rotate` | A new DEK; every DEK-encrypted row is re-encrypted in **one** transaction. Tables that current versions write, so new rows are re-encrypted: secret versions, MFA secrets, dynamic-secret configs and leases, notification channels, the TLS CA and the ACME cache. A table that holds only legacy rows from older releases, because no current version writes it: `password_resets` (the current password-reset flow does not use it). The retired `api_tokens` and `api_clients` tables are dropped at upgrade (#2541, ADR-113); rotation refuses a database that still has them until a server of this release has started once. | The master passphrase. |
| Change the master passphrase (departure, exposure, policy) | `admin encryption rotate-kek` | The wrapped DEK, under a KEK derived from the new passphrase and a fresh salt. The evidence-signing and audit-checkpoint keys change with it. | No data row and not the DEK value. The audit chain does change: a `system.audit_key_transition` event is appended and the verification state is re-signed under the new key (section 5). The database must still be reachable: it is read to finish an interrupted DEK rotation first. |
| Move the KEK to another provider (password, file, env, exec, shamir, tpm, aws-kms, gcp-kms, azure-kms) | `admin encryption migrate-provider --to-type ... --confirm` | The DEK wrapping only; the previous wrapped DEK is kept as `<dek_path>.migrate-backup.*`. | Secret values. Like `rotate-kek`, it needs the database reachable. |
| Replace the lost-admin recovery key | `admin recovery-key rotate` | The recovery verifier; the old key stops working at once. See [j5-lost-admin.md](j5-lost-admin.md). | Not an encryption key. |

Rotating the DEK does not change the audit-checkpoint key (it is KEK-derived); rotating the KEK
does. That matters for the audit chain: section 5.

**`rotate-kek` does not revoke.** It re-wraps the same DEK under a new KEK, so anyone who kept the
old passphrase and any old copy of `dek.key` (a backup archive, a `*.migrate-backup.*` file, an old
Secret revision) can still open the current DEK. Copies of the key files sit beside the live ones
(`dek.key.backup.*`, `dek.key.unbound-pending-*`, `*.pre-restore-*`) and in every earlier archive.

Cut-off after a departure or an exposure, three steps, in this order (file KEK, password provider):

1. `admin encryption rotate-kek --confirm`: the new passphrase. It does not touch the old copies.
2. `admin encryption rotate --confirm`: a new DEK, every row re-encrypted. After this an old
   passphrase with an old wrapped DEK yields only the superseded DEK, which opens no current row.
   A committed rotation also deletes `dek.key.backup.*` and shreds `*.migrate-backup.*` in the key
   directory, so on this host those two need no further step.
3. Deal with the copies still beside the live key files, server stopped:
   `admin encryption cleanup-old-keys --old-passphrase-file <file with the old passphrase>`
   (`*.migrate-backup.*`, `*.backup.*`, `*.pre-restore-*`, `dek.key.unbound-pending-*`). It is a
   two-step: without `--confirm` it only lists each copy and says whether the old passphrase
   opens it and yields the current DEK; the same command with `--confirm` shreds. It removes a
   copy only when it is shown to hold the **current** DEK (opens with the current key set, or
   with the old passphrase given), and a salt or manifest copy only when no wrapped-DEK copy is
   kept. Every other copy is printed `KEPT` and stays. It records each run in the audit chain,
   and refuses (nothing removed) while a rotation staging file (`*.pending`) is present or the
   database's KEK epoch is not this key set's: start the server once on the new key set, stop it,
   run again. Backup archives and previous databases (`<db>.pre-restore-*`, with `-wal`/`-shm`)
   are only listed, never touched.

   In the cut-off order it finds nothing to shred. Step 2 replaced the DEK, so every leftover
   copy now holds the superseded one: the command prints `OPENS with the old passphrase ... and
   yields an older DEK` and `KEPT`, and `--confirm` reports `nothing to remove` (SQLite, native,
   2026-12-30). Those copies open no current row; delete them yourself once the restored instance
   is verified. The command removes copies when step 1 stands alone, for example when the DEK
   rotation waits for a maintenance window: run it after step 1 and before step 2. `admin
   encryption migrate-provider cleanup --dry-run`, then `--confirm`, still covers
   `*.migrate-backup.*` (and a leftover `<backup>.restoring`); it is the fallback when the shred
   in step 2 logged a warning.

What stays valid after step 3: the data written or re-encrypted since step 2 is safe from the old
passphrase. Anything an attacker already holds a copy of stays readable: an archive taken before
step 2 opens with the passphrase that was current when it was taken (see "An archive taken before
`rotate-kek`", section 4) and holds the old DEK and the data under it. Copies outside this host,
older backup archives included, are closed only by deleting them. With any provider other than
`password` (a KMS included) step 1 is refused with "rotate-kek changes the master passphrase of
the password key provider": there is no passphrase to change, so the cut-off is step 2 and step 3
only, plus ending the old principal's access to the KMS key or secret store.

### Leaked master passphrase: the response, in order

Use this when the master passphrase of the `password` provider has leaked or may have leaked (a
former administrator, a passphrase seen in a ticket or a shell history). Do the four steps in this
order; each one assumes the one before it.

1. **Change the passphrase.** Cut-off step 1 above: `admin encryption rotate-kek --confirm`.
   It comes first so that the new DEK of step 2 is never wrapped under the leaked passphrase.
2. **Rotate the DEK and remove the leftover key copies.** Cut-off steps 2 and 3 above:
   `admin encryption rotate --confirm`, then delete by hand the leftover copies that cut-off step 3
   reports `KEPT` (they hold only the superseded DEK). Take a fresh
   backup right after (`admin backup`, as in the preflight, section 2) and rely on that one.
3. **Treat every archive taken before step 2 as readable.** Each one holds the old wrapped DEK,
   opens with the passphrase that was current when it was taken (section 4, "An archive taken
   before `rotate-kek`") and holds the values as they were then. Neither step 1 nor step 2 reaches
   it. Destroy the archives you do not need; the ones you keep stay readable by whoever has the
   leaked passphrase.
4. **Rotate the secret values themselves.** Steps 1 to 3 protect the copy in Keyorix, not the
   value: whoever opened an old archive or an old key copy already has the plaintext. Rotate at its
   source every value that was stored when such a copy was taken. The same DEK also encrypts the
   admin connection strings of dynamic-secret configs, the users' TOTP secrets, notification
   channel URLs and the TLS CA (the sweep's table list in section 1), so they are exposed in the
   same way.

With a KMS or any provider other than `password` there is no passphrase: a leaked credential for
the KMS key or secret store is answered by ending that access, then steps 2 to 4.

**Planned, not built.** One thing would shorten this and is not in the product today: DEK
rotation as part of `rotate-kek`, so that changing the passphrase also replaces the DEK; until
then they are two commands, steps 1 and 2 above. No release or issue is set for it yet.

## 2. Preflight (all of it, every time)

1. **Back up, off the host.** `admin backup` is the only rollback for a DEK rotation.

   ```bash
   keyorix-server admin backup --output /backups/keyorix-pre-rotation-$(date +%F).tar.gz --config ./keyorix.yaml
   ```

   The archive holds the database and every key file (including its own wrapped DEK). On SQLite
   stop the server first; on PostgreSQL it works beside a live server, but fails and leaves no
   archive if a rotation is in progress. `--output` must not exist. The passphrase comes from
   `KEYORIX_MASTER_PASSWORD`, `--passphrase-file`, `--passphrase-fd` or `--passphrase-stdin`.
   Captured (the same on PostgreSQL apart from the row count):

   ```
   Backup written to /backups/keyorix-pre-rotation.tar.gz (80 table(s), 146 row(s) total, 2 key file(s))
   Store this archive OFF this host. Restore with:
     keyorix-server admin restore --input /backups/keyorix-pre-rotation.tar.gz
   created backup archive /backups/keyorix-pre-rotation.tar.gz (80 table(s), 146 row(s), 2 key file(s))
   ```
2. **Check the current state.** Both are read-only and do not take the database lock, but
   they read the key directory, which a running server holds exclusively: beside a live server
   they print `another process holds the DEK lock exclusively (a live server, or an in-progress
   rotation/migrate-provider)` instead of a result. Stop the servers first (step 4):

   ```bash
   keyorix-server admin encryption status --config ./keyorix.yaml
   keyorix-server admin encryption validate --config ./keyorix.yaml
   ```

   Stop the server first: a live server holds the DEK lock, and `status` then prints
   `❌ another process holds the DEK lock exclusively ...`. A failed `status` exits non-zero
   (1), like `validate`: no keys yet (`❌ no wrapped DEK at ...`, for example the wrong
   directory or `dek_path`), a wrong passphrase (`❌ ... failed to unwrap DEK`), a missing
   passphrase source (`⚠️  KEYORIX_MASTER_PASSWORD is not set ...`) and the held lock all print
   their line and exit 1, so `status && rotate --confirm` stops at a failed check. A healthy
   key set exits 0 (and so does `Enabled: false`). Captured, healthy (exit 0):

   ```
   🔐 Encryption Status
   ==================
   Enabled: true
   DEK Path: keys/dek.key
   Salt Path: keys/kek.salt
   Initialized: ✅
   Key Version: v1
   Key Provider: password
     (passphrase-derived KEK; use `migrate-provider` to change)
   ```

   and with a server still running (exit 1; the same text follows as `Error: ...`):

   ```
   🔐 Encryption Status
   ==================
   Enabled: true
   DEK Path: keys/dek.key
   Salt Path: keys/kek.salt
   ❌ another process holds the DEK lock exclusively (a live server, or an in-progress rotation/migrate-provider) at <key dir>/dek.lock: resource temporarily unavailable — a live server or an in-progress rotation/migrate-provider is using this key directory; stop it or wait for it to finish, then retry
   ```

   `encryption validate` on a healthy set prints `🔍 Validating encryption setup...` and `✅ Encryption
   setup is valid`.

3. **Baseline the audit chain** so any change afterwards is yours to explain, and write a fresh
   external anchor (details in [audit-chain-break-runbook.md](audit-chain-break-runbook.md) §2, §7).
   `export-checkpoint` only exports the latest checkpoint the scheduler wrote (every 24 hours by
   default) and writes none itself: while the server is still up, run `keyorix audit checkpoint`
   first, or the anchor can stop far behind the chain (a PostgreSQL walk exported head 8 of a chain
   at 105):

   ```bash
   keyorix-server admin verify-audit --config ./keyorix.yaml          # server stopped; expect VALID, exit 0
   keyorix-server admin audit export-checkpoint --output /media/anchor/checkpoint-$(date +%F).json --config ./keyorix.yaml
   ```

4. **Keep every server stopped** on the database from here to the end of section 3 (stop them
   before step 3 on SQLite; `verify-audit` on the configured database and `export-checkpoint`
   take the same exclusive lock). All rotation commands refuse to run beside a live server or
   another admin command. `--force` overrides that refusal: do not use it here. On
   PostgreSQL `encryption rotate` and `encryption auth-encryption rotate` refuse `--force`
   (`--force cannot override it for a DEK rotation on PostgreSQL`): `dek.lock` only sees replicas on this host, and a replica on
   another host that is still running can commit a row under the old DEK after the sweep.
   The refusal applies while the database's presence lock is held. Captured with a server running on
   PostgreSQL (exit 1, nothing changed):

   ```
   $ keyorix-server admin encryption rotate --confirm
   Error: a Keyorix server (or another admin command) appears to be using this database (another process holds this database (a live server, or another admin command) via postgres advisory lock 872342) — admin commands must not run concurrently with either; stop it first, or pass --force if you are certain this is safe.
   Run admin commands with the server stopped: stop the server (for example 'systemctl stop keyorix'), run this command again, then start the server.
   $ keyorix-server admin encryption rotate --confirm --force
   WARNING: could not acquire this database's exclusive lock (another process holds this database (a live server, or another admin command) via postgres advisory lock 872342) — proceeding anyway because --force was given. A live server or another admin command may be concurrently using this database; this command is not protected against that race.
   Error: refusing to rotate the DEK: could not acquire this database's exclusive lock (...), and --force cannot override it for a DEK rotation on PostgreSQL: a replica on another host that is still running would commit rows under the old DEK after the sweep, and they become undecryptable once the old DEK is gone. Stop every server that uses this database (every replica, on every host), then retry without --force; ...
   ```

   `rotate-kek` and `migrate-provider` refuse `--force` on PostgreSQL the same way
   (`--force cannot override it for a KEK change on PostgreSQL`): a replica still running on the
   old key files keeps signing audit checkpoints under the old key, and audit verification then
   reads BROKEN on every replica. Next to replicas, run the KEK change offline: stop every server
   that uses the database (every replica, on every host), run it without `--force`, then start the
   replicas with the new key files (j6). SQLite is unchanged.
   With no server holding the lock, `--force` changes nothing: the same command runs the normal
   rotation on PostgreSQL, so the flag only matters when something holds the lock.
   `rotate-kek` and `migrate-provider` open the database for this lock (#3513) even though
   only key files change, so they fail with `cannot connect to the database to check for a
   running server` while the database is unreachable: make sure it is up (and reachable with
   the configured credentials) before you start.
5. **Have both passphrases ready** (for `rotate-kek`): the current one and the new one, the new
   one in a file with mode `0600` owned by you or root (the flag refuses anything group- or
   world-readable). There is no flag that takes a passphrase as an argument, by design.
6. Run on the server host. With `storage.type: remote` the rotation commands refuse ("must run on
   the server host").
7. **Rotate with the same version as the servers, never an older admin binary or image.**
   Never rotate with an N-1 admin binary: [UPGRADING.md, "The key-set manifest"](../UPGRADING.md#6za-the-key-set-manifest-first-start-adopts-your-key-files-2900)
   states the same rule for every key operation. Check `keyorix-server admin version` against the running servers' version. An admin binary
   that predates part of the rotation does that part wrong without knowing it: a v0.96.x
   `admin encryption rotate` against a database a v0.97 server has used re-encrypts every row
   but leaves the DEK epoch naming the old DEK, so replicas with the new key set refuse to start
   and replicas still holding the old key set start and write rows nobody can read later
   (recovery: section 6, "rotated with an older admin binary"). From v0.97 on the database records
   the newest rotation protocol of the servers that used it (`dek.rotation_protocol`), and an
   older admin binary that reads it refuses (`this binary's DEK rotation is older than the one
   this database's servers use`); v0.96.x binaries do not read it, so for them this rule is the
   only protection.

## 3. Run it

DEK, preview then do it ([j6](j6-key-rotation.md) shows the output):

```bash
keyorix-server admin encryption rotate --config ./keyorix.yaml --dry-run
keyorix-server admin encryption rotate --config ./keyorix.yaml --confirm
```

Before it commits, the rotation checks its own work inside the sweep transaction: it first
round-trips a sample of the newest secret versions through the new DEK, then reads back every
row it rewrote, in every swept table, and decrypts it with the new DEK. Any row that does not
decrypt stops the rotation before the commit, with the table and row id in the error
(`pre-commit verification of the DEK rotation failed: nothing was committed and the old DEK
stays active: secret_versions id=2 ...`). The log ends with `[sweep] pre-commit verification:
all N re-encrypted values decrypt under the new DEK` on success. The check reads every row a
second time, so plan for the sweep to take longer than the dry run.

KEK:

```bash
keyorix-server admin encryption rotate-kek --config ./keyorix.yaml --confirm \
  --passphrase-file ./old_master_password --new-passphrase-file ./new_master_password
```

The new passphrase must differ from the old one. When it finishes, set the new value everywhere
the server reads it (`KEYORIX_MASTER_PASSWORD`, the file `KEYORIX_MASTER_PASSWORD_FILE` points at,
or your provider's equivalent) **before** the next start, and update your offline copy.

With several replicas on one PostgreSQL database, follow [j6](j6-key-rotation.md) "Several
server replicas": stop all, rotate on one host, copy `dek.key` (and `kek.salt` for the password
provider) with `keyset.manifest.json` to the others, start. A replica holding an old `dek.key`,
or the new one without the new manifest, refuses to start. After `rotate-kek` a replica that still
has the key files and the master passphrase from before it refuses to start too (the database
records a KEK epoch, #4992; text and step in section 6.3). That check is in the binary of the
replica that starts: it exists on `main` and in no release yet (the newest, v0.97.0, does not have
it), and a replica on an older binary is not refused. Until your servers run a release that has
it, copy the new key files and passphrase to **every** replica before any of them starts and
delete the old ones.

## 4. Verify

```bash
KEYORIX_MASTER_PASSWORD_FILE=./new_master_password KEYORIX_CONFIG_PATH=./keyorix.yaml keyorix-server
keyorix-server admin encryption validate --config ./keyorix.yaml
keyorix secret get --id <id> --show-value        # the value is unchanged
keyorix audit logs --limit 20                    # admin.encryption.rotate / admin.encryption.rotate_kek
keyorix audit verify --full
```

`encryption validate` checks the key files and their permissions, not that the DEK opens the
data: with another install's `dek.key` in place it still prints `Encryption setup is valid`.
The check that the active key set decrypts every row is the dry run (server stopped; it
decrypts every row and writes nothing):

```bash
keyorix-server admin encryption rotate --dry-run --config ./keyorix.yaml
# good:  ✅ Dry run complete — no changes were made
# wrong: Error: dry-run rotation preview failed: ... failed to decrypt secret_version id=1: ...
```

The dry run does not read the PostgreSQL DEK epoch or the recorded rotation protocol: on PostgreSQL it
completed where `--confirm` was then refused for either (section 6.1, rows 4 and 5; drilled 2026-12-02,
section 8). A completed dry run says the key files open the data, not that the rotation will be accepted.

Then take a second backup (`admin backup`, as in the preflight) with the post-rotation keys, and
keep the **old** passphrase for as long as you keep any archive taken before a `rotate-kek`: that
archive restores only with the passphrase that was current when it was taken.

### An archive taken before `rotate-kek`

Run on 2026-12-02 (SQLite, binaries built from `origin/main`, throwaway instance, server stopped;
PostgreSQL not run, pending e2e VM). `admin backup` took the archive, then `rotate-kek --confirm`
ran, then the archive was restored. The archive's manifest signature is made with a key derived
from the KEK that was current at backup time, so the archive is tied to the **old** passphrase.
There is no separate `backup verify` command: `admin restore` verifies the signature before it
writes anything, and a restore into an empty directory is the check.

With the **old** passphrase, into a fresh directory (same config): it verifies and restores.

```
Restored 80 table(s), 6 row(s), 2 key file(s) from ../i4c/pre-rotation.tar.gz (backup created 2026-12-02T04:23:15Z)
verify-audit on the restored database: VALID
```

`admin encryption validate` then prints `Encryption setup is valid`, and `rotate --dry-run`
(decrypts every row) prints `Dry run complete — no changes were made`.

With the **new** passphrase it is refused, nothing is written, exit 1:

```
Error: failed to derive/verify the KEK: failed to initialize key manager: failed to unwrap DEK — wrong passphrase or corrupted key file: GCM open failed: cipher: message authentication failed
```

Restoring that archive over the already-rotated instance is refused first, because the archive is
behind the host's audit state (exit 1):

```
Error: refusing to restore: this backup's audit trail (3 event(s)) is 3 event(s) BEHIND this host's own last known state (7 event(s)) -- restoring it would silently un-revoke any user/credential access revoked since this backup was taken. Pass --allow-rollback if this is a genuine disaster-recovery restore of an intentionally older backup
```

With `--overwrite-existing --replace-existing-data --allow-rollback` and the old passphrase it
restores, keeps the replaced files as `<path>.pre-restore-<timestamp>`, and ends with
`verify-audit on the restored database: VALID`. The restored key files are the old ones, so after
that restore the **new** passphrase no longer opens the instance (`failed to unwrap DEK`); use the
old one, and rotate again if you still want the new one.

If a pre-rotation archive does not restore:

1. `failed to unwrap DEK — wrong passphrase`: you are using the new passphrase. Use the one that
   was current when the archive was taken (your offline copy).
2. Any other error from `admin restore` (not observed in this run): treat the archive as damaged.
   Do not use `--allow-rollback` to get past it; fetch another copy from the off-host store, or
   use the post-rotation archive from step 4.
3. If the old passphrase is gone and no post-rotation archive exists, the pre-rotation archive
   cannot be opened: take the post-rotation backup now, while the live instance still runs.

## 5. After `rotate-kek`: the audit chain

`rotate-kek` and `migrate-provider` carry the audit verification state over to the new key
(`docs/design-audit-key-transition.md`):

- Before any key file is written, they verify the chain under the old key and record a key
  transition signed by both keys.
- After the commit, they re-sign the state, the high-water mark and the retention anchor
  under the new key, append a `system.audit_key_transition` event and write a fresh
  checkpoint.

The command prints each step. If the command is interrupted after the key files commit, the
server finishes the transition at its next start. A recorded break or discontinuity is
carried over, not cleared.

With `audit.anchor_publication.dir` set, the command then publishes that fresh checkpoint
into the directory ("Published the checkpoint signed under the new key to ...", ADR-127
§5.5). The anchors already there are of the old key epoch: online they are listed, not
counted, so without this one a server on the new key would find no anchor it can use. When
the publication fails, the command prints a `WARNING` and the key change stands; `admin
validate` then reports "the newest audit checkpoint ... is not published in ..." until an
anchor of it is in the directory. Fix the directory and start the server: its start
publishes the newest checkpoint. Until then a server on the new key reads `not_proven` ("they
are signed under the key version ... the completed key transition replaced"). Since
2026-12-26 that exception covers only the replaced key version: a directory whose files all
fail to authenticate under the current key, with none under the replaced version, reads
`BROKEN` once publication has been on (ADR-127 §5.4, B4 note). Since 2027-01-01 `admin restore`
and `admin audit accept-loss` apply the same rule offline: inside that window they proceed;
after the first anchor under the new key was recorded, a configured directory holding only
anchors under the replaced key is refused.

- Online, `keyorix audit verify` reads `VALID` straight after an honest rotation. Check it:

  ```bash
  keyorix audit verify --full
  ```

  `audit verification state discontinuity (key transition)` means the transition record is
  missing, forged or for another key epoch. A key change by an older binary after a recorded
  one also reads this way. Treat it like any discontinuity
  ([audit-chain-break-runbook.md](audit-chain-break-runbook.md) sections 1 and 2).
- Offline, export the **new** key and a **new** anchor, and keep the old key:

  ```bash
  keyorix-server admin audit export-checkpoint-key --output /secure/checkpoint-<date>.key --config ./keyorix.yaml
  keyorix-server admin audit export-checkpoint --output /media/anchor/checkpoint-<date>.json --config ./keyorix.yaml
  keyorix-server admin verify-audit --checkpoint-key-file /secure/checkpoint-<date>.key \
    --previous-checkpoint-key-file /secure/checkpoint-<old-date>.key --config ./keyorix.yaml
  ```

  With the new key alone, `verify-audit` reads `VALID` and lists the transition's old-key
  signature under "not proven". With the previous key it also proves that a holder of the
  new key alone did not forge the pre-rotation state.
- **Older checkpoints and the key you verify with.** `rotate-kek` writes the fresh checkpoint
  itself ("a fresh checkpoint is signed under it when the chain verified"); no separate command
  is needed. What reads differently afterwards is which key you hand to `verify-audit`
  (reproduced on SQLite with the native binary, one checkpoint exported before the rotation;
  the three rows are pinned by `TestRotateKEK_PreRotationCheckpoint_OfflineVerify` in
  `internal/encryptionops`, which drives `rotate-kek` and the verifier `verify-audit` calls):

  | `verify-audit` run against the rotated database | Result |
  |---|---|
  | `--anchor <pre-rotation export> --checkpoint-key-file <old key>` | `Verdict: BROKEN`, exit 1: `audit high-water mark fails its signature under the supplied checkpoint key: supplied checkpoint key is version "ack-<old>", the instance signed with "ack-<new>": re-export the key after every rotate-kek, or pass the earlier one with --previous-checkpoint-key-file` (#4922). The database now carries state signed under the new key; the old key no longer authenticates it. This is the key mismatch, not tampering. |
  | `--anchor <pre-rotation export> --checkpoint-key-file <new key>` | `Verdict: VALID`, but the anchor is `present but UNAUTHENTICATED`: it was signed under the old key, so its claims are advisory and not cross-checked. |
  | the same, plus `--previous-checkpoint-key-file <old key>` | `Verdict: VALID`; the anchor is `authenticated and cross-checked against the live chain`, and `old-key signatures checked: 1`. |

  So after a `rotate-kek`, verify with the **new** key and pass the old one as
  `--previous-checkpoint-key-file`. To anchor going forward, export a new anchor with
  `admin audit export-checkpoint` as above.
- `compliance verify` still reports evidence packs signed before the rotation as "superseded
  key version", not tampered (the evidence-signing key is not carried over).

Rotate with the new binary only. Keep the old anchors, the old checkpoint keys and the note
of which key version signed them; do not overwrite them.

**Installs with purged audit history.** On an install that has had a retention purge, a key change
by an older binary leaves the retention anchor signed under the old key. The online walk then
needs genesis and reads broken, and a fresh checkpoint does **not** re-baseline it: the write
refuses the broken walk (RECOVERY-OPTIONS-1 F2). The current binary re-signs the anchor during the
transition, so this only follows a rotation done without it. To recover, rotate back to the previous
passphrase with the current binary, then rotate forward again with it.

A seal (an accepted audit loss, `admin audit accept-loss`) is carried over like the other signed
artifacts: the chain still reads `sealed` after the rotation, online and with the new key offline.
If the seal record cannot be trusted when the transition completes (replaced, garbled or forged
after the rotation was prepared, or an acceptance left unfinished), completion stops with
`the audit seal record cannot be trusted ... not completed` and signs nothing: no high-water
mark or checkpoint is re-signed against a seal list it cannot authenticate. The key change itself
stands. Treat the seal record as tampered with
([audit-chain-break-runbook.md](audit-chain-break-runbook.md) §7 and §8) and investigate. The
server retries the completion at every start and finishes it once the seals authenticate again.
Finish an unfinished acceptance (re-run `admin audit accept-loss`, read the plan, then complete it
with the `--resume-seal <digest>` the plan prints) before a key change when you can. If the key
change came first, do the same with the new key (the record digest does not change with the
key): the transition record
names the checkpoint and high-water mark the acceptance had not rewritten yet, signed under the
previous key, so the resume completes; the next server start then completes the key change
(audit-chain-break-runbook.md §8, #3814).

## 6. Rollback

There is no command that reverses a DEK rotation: no `admin encryption` subcommand and no flag of
`rotate` puts the old DEK back. The two ways out are **roll forward** (finish the rotation, get the
new key set to where it is needed, or run `keyorix-server admin encryption rotate --config ./keyorix.yaml --confirm`
again to move to a fresh DEK) and **restore the pre-rotation archive**
(`keyorix-server admin restore --input <archive> --overwrite-existing --replace-existing-data --config ./keyorix.yaml`,
with `--allow-rollback` when the restore refuses an archive that is behind the host's audit
trail; the full procedure is below). Roll forward whenever you can: a restore loses every write
made since the archive was taken. Whichever you choose, do not rotate with an N-1 admin binary
(preflight step 7; [UPGRADING.md](../UPGRADING.md#6za-the-key-set-manifest-first-start-adopts-your-key-files-2900)).

### 6.1 A DEK rotation that failed midway

Every one of these leaves exactly one DEK under which every row decrypts. Rehearsed on SQLite
with the commands below (DEK-ROTATE-SAFETY-1); the PostgreSQL fence, epoch and older-binary rows
were also run natively on 2026-12-02 (section 8) and are pinned by the pg-gated tests named in
`internal/encryption/INVARIANTS.d/`. The first row
is pinned in `internal/encryption` for both of its causes: a row damaged before the rotation
(`TestRotateDEKWithSweep_RowCorruptedAtRest_CommitsNothing`: the canary refuses a damaged secret
version, the sweep a damaged row of another table after it has rewritten the secret versions) and
a rewrite the new DEK cannot open (`TestRotateDEKWithSweep_PreCommitVerify_UndecryptableRewrapCommitsNothing`).
In each case nothing is committed, `dek.key.pending` and the redo marker are gone, and the old DEK
on disk still decrypts every undamaged row.

| What you see | State | What to do | What is lost |
|---|---|---|---|
| `pre-commit verification of the DEK rotation failed: nothing was committed and the old DEK stays active: <table> id=<n> ...`, or `re-encryption sweep failed — old DEK remains active: ... failed to decrypt <table> id=<n>` | Rolled back. `dek.key` is unchanged and `dek.key.pending` was removed; on PostgreSQL the epoch fence was lifted, so servers write again once started. | The named row does not decrypt under the **current** DEK either (a `canary ... does not decrypt under the current DEK` message says so): the damage predates the rotation. Find the row's last good copy: restore the latest archive that has it (the whole archive, below), or, if the row is an old version nobody needs, have it removed through the normal delete path. Then re-run `rotate --dry-run` (it must complete) and the rotation. If the row decrypts under the current DEK but not the new one (`... does not decrypt under the new DEK`), stop and report it: the rewrite itself was wrong. | Nothing the rotation did. The damaged row was already unreadable. |
| The command was killed, the host lost power, or the database connection dropped during the sweep (no `✅ DEK rotated` line) | The sweep transaction was rolled back. `dek.key` is the old DEK; a `dek.key.pending` may be left. | Run `encryption status`, then `rotate --dry-run` (must complete under the old DEK), then re-run the rotation: it discards the stale `dek.key.pending` first. Do not delete or copy `dek.key.pending` by hand. | Nothing. |
| `re-encryption sweep failed and may have committed — <dek_path>.pending was kept` or `failed to promote pending DEK to active after the re-encryption sweep committed` | The rows may already be under the new DEK, and `dek.key.pending` is its only copy. | Fix the cause the message names (disk full, read-only remount), then **on this host** run `encryption upgrade-aad` (it does not change the DEK; like every key-writing command it finishes an interrupted rotation first; `rotate --dry-run` does not) or start the server: either promotes `dek.key.pending` when the database's redo marker committed and discards it otherwise. Then `rotate --dry-run` must complete. Back up the key directory first; never delete `dek.key.pending`. | Nothing, if `dek.key.pending` survives. If it is lost after the commit, every swept row is lost with it: restore the archive. |
| PostgreSQL: `refusing to rotate: the database's DEK epoch is "..." but this host's DEK fingerprint is "..."` | Refused before anything was written (exit 1). The line is wrapped in `DEK rotation failed: ... re-encryption sweep failed — old DEK remains active: this server's DEK is not the DEK the database is encrypted under:` (the first row's wrapper, with the epoch as the cause). | This host's key files are not the database's current key set (another host rotated). Copy the current key files here, or run the rotation on the host that has them. | Nothing. |
| `this binary's DEK rotation is older than the one this database's servers use` | Refused before anything was written (exit 1, ends `(nothing was changed)`). Only a binary that reads the recorded protocol can say it: a v0.96.x admin binary never sees it (section 6.2, older admin binary). | Run the rotation with the servers' version (preflight step 7). | Nothing. |

### 6.2 A DEK rotation that succeeded but was wrong

| What happened | How it shows | What to do | What is lost |
|---|---|---|---|
| The new key set did not reach every replica | That replica refuses to start (`the database's DEK epoch is ... this server's DEK fingerprint is ...` on PostgreSQL; a key-set manifest refusal without the new manifest). | Copy the current key files, `keyset.manifest.json` included, from the host that rotated and start it ([j6](j6-key-rotation.md)). | Nothing: no row was written under the old DEK. |
| The new `dek.key` was overwritten with the old one (config management, a stale volume snapshot) and no copy of the new one is left | `rotate --dry-run` fails with `failed to decrypt secret_version id=...` on every row; `encryption validate` still says valid. | Look for the new key set first: the rotating host's key directory, a post-rotation backup, `*.pre-restore-*` files. If it exists, put it back (roll forward). If not, restore the pre-rotation archive with `--allow-rollback` (below). | With a restore: every write since the archive (rehearsal: the one version written after the rotation was gone), and every revocation since comes back. |
| Rotated with an older admin binary (v0.96.x against a v0.97 database) | The rotation is not refused: v0.96.3 against a v0.97 database exits 0 with `✅ DEK rotated successfully`, plus `note: could not record this action to the audit chain (database not usable: ... database schema epoch 10 ... this binary's schema epoch 2 ...)`, so no audit event names it. `dek.epoch` still names the old DEK and `dek.rotation_protocol` stays 2. The current server on the rotating host is then refused **first on the key-set manifest**, which the older binary does not maintain (`key file consistency: key material does not match the key-set manifest keys/keyset.manifest.json: keys/dek.key ...`, exit 78). Once the manifest is dealt with, a server with the new key set is refused on the epoch (`refusing to start: this server's DEK is not the DEK the database is encrypted under: the database's DEK epoch is "<old>", this server's DEK fingerprint is "<new>"`), and the current `rotate --confirm` on that host is refused with the section 6.1 epoch line (its `--dry-run` still completes). Replicas with the old key set start but cannot read the swept rows. | Stop every server at once: an old-key replica writes rows nobody can read later. Distribute the new key set to every host. On the host that rotated, remove `keys/keyset.manifest.json` ([UPGRADING.md section 6za](../UPGRADING.md#6za-the-key-set-manifest-first-start-adopts-your-key-files-2900): the next start adopts the files with a WARN and an audit event). Then, with every server stopped, remove the stale epoch with the emergency SQL `DELETE FROM system_metadata WHERE key = 'dek.epoch';` and start **one** server with the new key set: it records the epoch again only after its DEK decrypts the newest secret version (drilled: the epoch row read the new DEK's fingerprint after that start and every seeded secret, login and token still worked). If it refuses (`cannot decrypt its newest secret version`), an old-key replica wrote after the rotation: restore the pre-rotation archive. | Without a restore, nothing, provided no old-key replica wrote. With one, every write since the archive. The rotation itself is missing from the audit trail. |
| The rotation was fine but you want the old DEK back | Nothing is wrong. | Do not. Rotate again (roll forward) if the new DEK is suspect. Restoring the archive is the only way back to the old DEK. | With a restore: every write since the archive. |

### 6.3 Other rotations

| Where it went wrong | What to do |
|---|---|
| A KEK re-wrap (`rotate-kek`, `migrate-provider`) was killed or the host lost power | Nothing special: it leaves either the old or the new wrapped-DEK file, never a torn one. Run `encryption validate`, then re-run it if you still want it. |
| `rotate-kek` done, the server will not start (`wrong passphrase or corrupted key file`) | The configured passphrase is still the old one. Set the new one; nothing is lost. |
| `rotate-kek` (or `migrate-provider`) done, and a replica that did not get the new key files starts with its old key files and the old passphrase: the process exits at start with `refusing to start: this server's KEK is not the KEK the database is under: the database's KEK epoch is "kep-...", this server's KEK epoch is "kep-...". The KEK was changed on another host (`admin encryption rotate-kek` or `migrate-provider`) and this server still has the key files and passphrase from before the change: copy the current key files (dek.key, kek.salt, keyset.manifest.json) from the host that changed the KEK, set the current master passphrase or key provider, and restart this server. On Kubernetes, do not roll back the key Secret or the master passphrase Secret to the pre-rotation ones (a `helm rollback` across a KEK change is refused the same way): update them to the current key set. Starting with this KEK would sign audit checkpoints under the old audit key, which every server on the new key set reports as a broken audit chain` | Nothing was written: the refusal comes before the server signs anything, and the same host is refused by every key-writing command (`encryption rotate`, `upgrade-aad`, `rotate-kek`, `migrate-provider`, `auth-encryption rotate`, `auth-encryption migrate`) and by `admin backup`, before a key file, a row or an archive is written. On that host: copy `dek.key`, `kek.salt` and `keyset.manifest.json` from the host that ran the key change, set the current master passphrase (or key provider), start. Do not start it on the old files to "see if it works": before this check it started, signed an audit checkpoint under the old key and left `audit verify` `BROKEN` on every replica with a sticky alarm. The check is on `main` and in no release yet (v0.97.0 does not have it), so on a released binary this row does not apply and the copy-to-every-replica-first rule of section 3 is the only protection. |
| `rotate-kek` stopped after its key files were committed but before its last database step | The KEK epoch in the database may still name the old KEK, so until then a host on the old pair still starts. Start one server on the new pair: it completes the KEK epoch, and from then on a host on the old pair is refused (`TestKEKEpoch_InterruptedChangeCompletedByNewKEK`, `internal/encryption`). |
| An archive taken **before** `rotate-kek` has to be restored on the rotated host | The archive is bound to the **old** passphrase (its manifest key and its wrapped DEK are the old KEK's). The new passphrase is refused at the unwrap; the old one is refused as a rollback without `--allow-rollback`, and with it the restore succeeds and puts the host back on the old key set (the old passphrase starts, the new one is refused, the rotation is undone, every later write is gone). To recover data without undoing the rotation, restore onto a separate host. Rehearsed by `scripts/drills/kek-archive.sh` (SQLite and PostgreSQL); see [the incident-response plan](../security/incident-response-plan.md) 8.1. |
| `rotate-kek` done, and you want the old passphrase back | Rotate again with the sources swapped: `--passphrase-file ./new_master_password --new-passphrase-file ./old_master_password`. This re-wraps the same DEK under a fresh salt and again changes the checkpoint key (section 5). |
| `migrate-provider` was interrupted after the re-wrap | The previous wrapped DEK is on disk as `<dek_path>.migrate-backup.<nanoseconds>-<random>` (each run creates its own and never overwrites an earlier one); the DEK's plaintext value did not change. Keep it until you have verified. The server then names it in its start error; follow [Interrupted `rotate-kek` or `migrate-provider`](#interrupted-rotate-kek-or-migrate-provider). |
| `migrate-provider` failed verification and restored the previous DEK | The restore writes `<backup>.restoring` and renames it over `dek_path`, so `dek_path` is either the re-wrapped or the restored file, never a torn one. If the command was killed during the restore, a leftover `<backup>.restoring` is a complete copy of the backup; `migrate-provider cleanup` lists and removes it with the backups. |

### Interrupted rotate-kek or migrate-provider

Both leave `dek.key` wrapped under a KEK the configuration does not produce yet if they are
killed at one point, and every start then fails with `failed to unwrap DEK — wrong passphrase
or corrupted key file`. That error now names the leftover file it found and the line below
that applies. Stop the server and copy the key directory aside before you change anything.

| The error names | What happened | Recovery |
|---|---|---|
| `<salt_path>.pending exists: a rotate-kek was interrupted after it re-wrapped ...` | `rotate-kek` was killed after it renamed the new `dek.key` into place and before it renamed the salt. `dek.key` is under the new passphrase and the salt in `<salt_path>.pending`. | `mv <salt_path>.pending <salt_path>`, then start with the **new** passphrase. The start reconciles `keyset.manifest.json` with the renamed salt. |
| `<salt_path>.pending and <dek_path>.pending exist: a rotate-kek was interrupted before it replaced ...` | `rotate-kek` was killed before it touched `dek.key`, which is still under the previous passphrase. | Do not rename either file. Start with the **previous** passphrase (the next key writer or start resolves the leftovers) and re-run `rotate-kek`. |
| `<dek_path>.migrate-backup.<...> is the newest migrate-provider backup` | `migrate-provider` was killed after the re-wrap, or finished and `storage.encryption.key_provider` was not updated. `dek.key` is under the target provider; the backup is the same DEK under the previous one. | Set `storage.encryption.key_provider` to the provider you migrated to (the one `migrate-provider` printed) and start. To go back, run `keyorix-server admin encryption migrate-provider --to-type <previous provider> --confirm` from there. Keep the backup until the server starts; then `migrate-provider cleanup`. |

`admin backup` is refused while `<dek_path>.pending` or `<salt_path>.pending` exists, because
`admin restore` would refuse that archive on any other host. Start the server once, then back
up again. A `<salt_path>.pending` still there after a successful start was never used: the
start's log says so. With the server stopped, run `keyorix-server admin encryption
clear-stale-salt-pending` (`--dry-run` first): it removes the file only after proving the active
key set opens with the current passphrase without it, with no DEK staging file present and no
`rotate-kek` running, and refuses otherwise; then back up. Until then `admin validate --posture` reports `backups are refused: key-rotation staging file
present`. Never delete `<dek_path>.pending` by hand. On PostgreSQL with several key directories
the backup is also refused from a directory whose DEK is not the database's (`dek.epoch`), for
example after another directory's rotation committed its sweep: finish the rotation there and
distribute the new key set first ([multi-replica-keys.md](../multi-replica-keys.md)).

If the target provider cannot open `dek.key` (the KMS key is gone, the shares are lost), the
backup is the only copy under a KEK you still have. Restore it by rename, server stopped:
`cp -p <backup> <dek_path>.restoring && mv <dek_path>.restoring <dek_path>`. The key-set
manifest still records the re-wrapped DEK, so the next start refuses the file as not matching
it; once you have confirmed `<dek_path>` is that backup, move `keyset.manifest.json` aside so
the start adopts the current files (with a WARN and an `encryption.keyset_manifest_adopted`
audit event), as `migrate-provider`'s own rollback error says.

Restoring the archive (server stopped, same config and key paths, passphrase current when the
archive was taken):

```bash
keyorix-server admin restore --input /backups/keyorix-pre-rotation-<date>.tar.gz --overwrite-existing --replace-existing-data --config ./keyorix.yaml
```

`--overwrite-existing` moves each existing file aside to `<path>.pre-restore-<timestamp>` rather
than truncating it. On its own it only replaces an empty (migrated) database, the re-run of an
interrupted restore: a database that holds data is refused with `the restore target database
holds data (tables with rows: ...)`, and nothing is changed. Restoring over the rotated
deployment replaces its data, so it also takes `--replace-existing-data`. On SQLite the database
file is moved aside like the key files; on PostgreSQL its rows are deleted inside the load
transaction and only a backup keeps them, so take one (`admin backup`) before the restore. The restore verifies the archive's signed manifest before writing, runs
`verify-audit` and fails on BROKEN. It refuses an archive that is behind the host's
`.audit-highwater-witness`; `--allow-rollback` overrides that, and records an
`admin.restore_rollback_override` audit event. Whether a pre-rotation archive trips that check
depends on whether the rotation advanced the witness; be ready for either. In the rehearsal
(SQLite, one rotation and one write after the archive; recorded before `--replace-existing-data`
existed, which both commands now also need) it did:

```text
$ keyorix-server admin restore --input ./backups/pre-rotation-2.tar.gz --overwrite-existing
Error: refusing to restore: this backup's audit trail (6 event(s)) is 1 event(s) BEHIND this host's own last known state (8 event(s)) ...
$ keyorix-server admin restore --input ./backups/pre-rotation-2.tar.gz --overwrite-existing --allow-rollback
verify-audit on the restored database: VALID
```

Afterwards every version from the archive decrypted under the restored key set and the version
written after the archive was gone. Run `rotate --dry-run` after a restore to confirm the
restored keys open every row, then start the servers with the restored key set on every host
(with several replicas, every host gets the restored key files, or it refuses to start). An
archive from before an accepted audit loss is refused as a rollback the same way, whatever its
event count.

## 7. What not to do

- **Do not use `--force`** to run a rotation beside a live server. The lock is what keeps a
  replica from writing under the key you are replacing (on PostgreSQL `encryption rotate`
  and `encryption auth-encryption rotate` refuse `--force` for that reason).
- **Do not rotate with an admin binary older than the servers** (preflight step 7), and do not
  start a server holding the old key set after a rotation to "see if it still works".
- **Do not delete `dek.key.pending`** after a failed or interrupted rotation: after a commit it is
  the only copy of the DEK the rows are under. The next key-writing admin command or server start
  on that host settles it.
- **Do not skip the backup**, and do not keep it only on the host that is being rotated.
- **Do not lose the old passphrase** while any archive taken before a `rotate-kek` is still one
  you may need.
- **Do not copy `dek.key` alone** to another replica: copy `keyset.manifest.json` with it (and
  `kek.salt` with the password provider), or confirm the replicas share the keys volume. Without
  the manifest the replica refuses to start; do not remove its manifest to get past that, which
  turns off the mixed-set check for that start.
- **Do not delete `*.migrate-backup.*` or `*.pre-restore-*` files** until the result is verified.
  `admin encryption migrate-provider cleanup --dry-run`, then `--confirm`, is the supported
  deletion of the `*.migrate-backup.*` files (and of a leftover `<backup>.restoring`, section
  6.3); it finds nothing else (`No migrate-backup files found — nothing to clean up.` while
  `dek.key.pre-restore-<timestamp>` sits next to it). It takes the key-directory lock
  (`dek.lock`) exclusively, so it refuses while a server or a `migrate-provider`/rotation
  runs, `--force` or not: stop the server first. The `*.pre-restore-*` key files that `admin
  restore --overwrite-existing` leaves (a `dek.key` copy included) are handled by `admin
  encryption cleanup-old-keys` (cut-off step 3, section 1): it shreds only those shown to hold
  the current DEK and prints `KEPT` for the rest. It only lists the previous database and its
  `-wal`/`-shm`: delete them yourself once the restored instance is verified and you hold the
  archive you still need.
- **Do not put a passphrase on a command line, in shell history or in a shared log.** Use a
  `0600` file, a descriptor, or stdin; the new passphrase on a `migrate-provider` back to the
  password provider comes from `KEYORIX_NEW_MASTER_PASSWORD` or the `--new-passphrase-*` flags.
- **Do not read an offline BROKEN right after `rotate-kek` as tampering** before comparing key
  versions (section 5), and do not treat a rotation as a fix for a broken chain: rotation neither
  repairs nor hides one ([audit-chain-break-runbook.md](audit-chain-break-runbook.md)).
- **Do not lose the key files.** `dek.key` and `kek.salt` are useless without the database and the
  database is unreadable without them; the preflight archive carries both.

## 8. Rehearse and gaps

`scripts/drills/key-rotation.sh` and `scripts/drills/rotation-under-load.sh` rehearse the offline
operations on a throwaway instance (see the end of [j6](j6-key-rotation.md)). The Kubernetes and
container variants, cloud KMS, TPM and Shamir providers are not covered by them: pending the e2e VM.
The recovery paths in section 6 were run with the real `keyorix-server admin` commands on a
scratch SQLite instance (DEK-ROTATE-SAFETY-1: a rotation refused over a damaged row, a rotation
killed with SIGKILL during the sweep, a lost new `dek.key` recovered by restoring the archive);
the PostgreSQL-only rows (epoch fence, `--force` refusal, older admin binary) were run natively on
PostgreSQL on 2026-12-02 (below; `scripts/drills/key-rotation.sh`, leg E) and are also pinned by
pg-gated tests.

PostgreSQL-only rows (RUNBOOK-PG-DRILLS-DEC-1, 2026-12-02, `18d825ea4`, native binaries, PostgreSQL, a seeded
install of 5 secret versions). Epoch fence: `keyorix-server admin encryption rotate --confirm` in the
background, `SELECT value FROM system_metadata WHERE key='dek.epoch'` polled until it read `rotating:<old
fingerprint>`; the rotation printed `DEK rotation: encrypted writes are now refused on every replica; waiting
10s for replicas to observe it`, the sweep committed 10 s later and the epoch then read the new fingerprint.
A second server started from a copy of the pre-rotation key directory during that window exited within about
a second and did not wait:

```text
an admin operation is running against this database (postgres advisory lock 872342); retry when it finishes
```

The epoch still read `rotating:<old fingerprint>` after that attempt. The same server started after the
rotation completed was refused on the epoch, and `rotate --confirm` from that host (exit 1) was refused with
nothing written (the original host still served every seeded secret, login and token):

```text
failed to initialize encryption: refusing to start: this server's DEK is not the DEK the database is encrypted under: the database's DEK epoch is "03f85f47...", this server's DEK fingerprint is "8de31139...". The DEK was rotated on another host (or this host has another installation's key files): copy the current key files (dek.key, kek.salt) from the host that rotated before starting this server. Starting with this DEK would write rows nobody can decrypt once the old DEK is gone
Error: DEK rotation failed: DEK rotation with sweep failed: re-encryption sweep failed — old DEK remains active: this server's DEK is not the DEK the database is encrypted under: refusing to rotate: the database's DEK epoch is "03f85f47..." but this host's DEK fingerprint is "8de31139...", so this host's key files are not the database's current key set
```

Older admin binary: the `keyorix-server_darwin_arm64` of the v0.96.3 release (version `v0.96.3`, commit
`b9ef496`, SHA-256 checked against that release's `checksums.txt`; the cosign signature was not verified) ran
`admin encryption rotate --dry-run` and `--confirm` against a database the current server had used
(`dek.epoch` and `dek.rotation_protocol` = 2 beforehand). Both exited 0 and printed `✅ DEK rotated successfully`;
the epoch and the protocol read the same afterwards, and the run ended with the audit-chain note quoted in
section 6.2. The current server was then refused first on the manifest, and after `rm keys/keyset.manifest.json`
on the epoch (texts in section 6.2 and above); the current `rotate --dry-run` completed (exit 0) and `rotate
--confirm` was refused with the "this host's DEK fingerprint" line (exit 1). The recovery of section 6.2
(`DELETE FROM system_metadata WHERE key = 'dek.epoch';`, one server started) re-recorded the epoch and
`verify_seed` found every secret, the MFA login, the share and the machine token intact. The text `this binary's
DEK rotation is older than the one this database's servers use` needs a recorded protocol above the binary's;
the current binary implements 2 and nothing newer exists to write one, so the drill set
`dek.rotation_protocol` to 3 by SQL as a stand-in for a newer release. The current `rotate --confirm` then
exited 1 and wrote nothing, the dry run completed:

```text
Error: this binary's DEK rotation is older than the one this database's servers use: this database records DEK rotation protocol 3 (written by a newer Keyorix server or admin command), this binary implements 2. Refusing to rotate: this binary could leave the database in a state the newer servers refuse or misread. Run `admin encryption rotate` with the same version as the servers, never an older admin image (nothing was changed)
```

The 6.2 row's "start but cannot read the swept rows" was run on 2026-12-04 (`scripts/pg-migration-proof/older-binary.sh`
at `dc3955cea`, PostgreSQL, the older binary built from the `v0.96.3` tag): after the older rotation the
current binary on its own pre-rotation key set started and `keyorix secret get --id 1 --show-value` failed
with `Failed to get secret value (HTTP 500)` (step 5.3, `KNOWN`); on the key set the older binary wrote the
current server was refused on the manifest (step 5.2, `PASS`); `10 step(s), 0 failed`.

KEK epoch (#4992, section 3 and 6.3), run on `main` at `dc3955cea` on 2026-12-04, native binaries, SQLite and
PostgreSQL. `scripts/pg-migration-proof/multireplica.sh` (two replicas on one PostgreSQL database), step 4
then 5: `rotate-kek` on A with both replicas stopped, both replicas started on the new key set and new
passphrase (every secret read, `audit verify --full` `VALID` on both), then B started on its pre-rotation
key files with the **old** passphrase was refused (`5.1 PASS`, the section 6.3 text) and `audit verify
--full` on A afterwards read `VALID` (`5.2 PASS`); `26 step(s), 0 failed`. The same refusal is pinned by
`TestKEKEpoch_SQLiteRolledBackKeyDirRefusedAfterRotateKEK` and
`TestKEKEpoch_StaleReplicaRefusedAfterRotateKEK_Postgres` (`server`; the second ran against PostgreSQL and
was not skipped), every key command by `TestKEKEpoch_KeyWritersRefusedOnStaleKEKHost`
(`internal/encryptionops`: `rotate`, `upgrade-aad`, `rotate-kek`, `migrate-provider`, `auth-encryption
rotate` and `migrate`), `admin backup` by `TestBackup_RefusesStaleKEKKeyDir` (`server/admin`), and the
interrupted `rotate-kek` by `TestKEKEpoch_InterruptedChangeCompletedByNewKEK` (`internal/encryption`). Not
covered by any of these: a replica on a binary without the check (v0.97.0 and older) is not refused, and
a Kubernetes or container replica (pending e2e VM).

Capture check (PILOT-RUNBOOK-CAPTURES-NOV-1, 2026-11-22, `deb388fb3`, native binaries, SQLite and PostgreSQL):
`admin backup` (success, and the refusal with a leftover `keys/kek.salt.pending`: exit 4), `admin encryption
status` and `validate`, `admin encryption rotate --dry-run` and `--confirm`, `admin encryption rotate-kek
--confirm`, `admin audit export-checkpoint` and `export-checkpoint-key`, `admin verify-audit` before and after
each rotation, the online `keyorix audit verify --full`, and the PostgreSQL `--force` refusal behaved as sections 2 to 6
and [j6](j6-key-rotation.md) show. The two-key combination `--checkpoint-key-file <new> --previous-checkpoint-key-file
<old>` (section 5) and the `--anchor <pre-rotation export>` rows were run by RUNBOOK-CAPTURE-2 on 2026-11-18
(`c60a499ff`, SQLite); this pass re-ran only the row with the new key (`Verdict: VALID`, the anchor
`present but UNAUTHENTICATED`, `old-key signatures checked: 0`) because the old key was not exported before
the rotation. Not run: `migrate-provider`, the KMS, TPM and Shamir providers, containers and Kubernetes
(pending e2e VM).

Gaps in the product today:

- No online rotation: the window is the servers being stopped.
- No command to reverse a DEK rotation other than restoring an archive (by decision: roll
  forward, or restore).
- No command repairs a DEK epoch left stale by a rotation with an older admin binary; section 6.2
  uses emergency SQL for it.
- The pre-commit check proves every rewritten row decrypts under the new DEK, not that it
  decrypts to the same value; only its sample compares values.
- `verify-audit` checks the latest checkpoint and the key transition records, not every older
  checkpoint: older-epoch checkpoints other than the one each transition names are not
  re-verified (section 5).
- Known limitation: a DEK rotation cannot be reversed with a command (see the second bullet above);
  the product decision between roll-forward-or-restore and a reverse command is pending.
- The audit chain after a rotation is checked against the database only: on PostgreSQL there is no
  witness outside it that the running server keeps, so a restore of the whole database to an earlier
  consistent point under the same keys, made while no server runs, reads `VALID` afterwards (a snapshot
  from before a `rotate-kek` is a different case and is not covered here). A checkpoint export
  (`admin audit export-checkpoint`) kept off the host does catch it, and so does a directory of
  published anchors: with `audit.anchor_publication.dir` set (off by default; on `main`, in no
  release yet) the server publishes each signed checkpoint to it. What is and is not detected today:
  [known-limitations.md](known-limitations.md), "PostgreSQL has no audit high-water witness".
- (Corrected by RUNBOOK-CAPTURE-2: an earlier version of this list said no command accepts an audit loss.
  `keyorix-server admin audit accept-loss` exists; see
  [audit-chain-break-runbook.md](audit-chain-break-runbook.md) section 7.)
