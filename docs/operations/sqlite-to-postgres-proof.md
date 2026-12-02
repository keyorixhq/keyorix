# SQLite to PostgreSQL migration proof

Session VERIFY-SQLITE-TO-PG-MIGRATION (backlog R1.8, pilot ready), run 2026-12-01 on a Mac with native
binaries built from `main` at `f4cb3aac7`. This page records what was run, what it showed, and what was
not proven. The command-by-command record of the final run is
[sqlite-to-postgres-proof-transcript.txt](sqlite-to-postgres-proof-transcript.txt) (the TOTP secrets,
tokens and recovery codes of the throwaway instances are never printed; only SHA-256 hashes of secret
values are compared).

## Verdict

| Claim | Result |
|---|---|
| A supported SQLite to PostgreSQL path exists | **Yes**: `keyorix-server admin backup` on the stopped SQLite instance, then `admin restore` into an EMPTY PostgreSQL database ([SELF_HOSTING.md](../SELF_HOSTING.md#moving-from-sqlite-to-postgres)). There is no separate migration tool |
| No data lost: every table equal | **Proven**: all 80 tables have the same row count and order-independent SHA-256 of every row (389 rows in the pilot-shaped run, 10,278 rows in the documented large drill) |
| Every secret value reads back identical | **Proven**: 24 secrets (one with 3 versions, one with 2), SHA-256 of each current value equal on SQLite, on PostgreSQL right after the move, after a KEK rotation, after a DEK rotation and on a PostgreSQL restore |
| Logins incl. MFA and recovery code | **Proven**: admin and a second user log in with password + TOTP on PostgreSQL; an unused recovery code works, and a recovery code consumed on SQLite is refused on PostgreSQL |
| PAT, machine-identity token, break-glass | **Proven**: the PAT and the machine token authenticate on PostgreSQL; the break-glass activation history is unchanged |
| Audit chain not broken, not restarted | **Proven**: 102 events VALID on SQLite (incl. the rotate-kek event); 103 on PostgreSQL (the restore appends exactly one `admin.restore_completed`), VALID, also against the off-host anchor exported before the move; head row 102 keeps its entry hash and the next event chains onto it |
| KEK and DEK rotation work on PostgreSQL | **Proven**, with one operator-facing defect (below): after `rotate-kek` the old passphrase is refused and every secret still reads back; the chain stays VALID (206 events) |
| Backup and restore on the new backend | **Proven**: PostgreSQL to a second empty PostgreSQL database, 80 tables equal (one documented difference, below), chain VALID, secrets, PAT and MFA login work |
| Rollback | **Proven**: the SQLite file is byte-identical before and after the restore and after all PostgreSQL phases; pointing the config back at it starts, reads the same secrets, accepts the PAT and the MFA login, chain VALID |
| TLS `verify-full` to PostgreSQL | **Not proven** (see "Not proven") |
| PostgreSQL 17 | **Not proven**: the server used was 16.16 |

## What was run

- **Host:** a Mac (Darwin 25, arm64), no containers. `keyorix-server` and `keyorix` built from `main`
  at `f4cb3aac7` with the local Go toolchain; not the published release binaries.
- **PostgreSQL:** the sandbox helper (`kpg`): PostgreSQL **16.16** (Homebrew) on loopback, plain
  connection (`sslmode=disable`; the server logs its own warning that the connection is unencrypted).
- **Run 1, the documented drill:** `scripts/migrate/sqlite-to-pg-check.sh` (see
  [drill-sqlite-to-postgres.md](../operator/drill-sqlite-to-postgres.md)). Result
  `SQLITE -> POSTGRESQL MIGRATION CHECK PASSED` in 150 s: 10,066 chained audit events after a retention
  purge, 28 non-empty tables, 10,278 rows, all 80 tables equal, chain VALID also against the checkpoint
  exported before the move, retention anchor byte-identical, the SQLite file byte-identical after the
  restore, PostgreSQL back to SQLite, `kill -9` during restore and its documented recovery, and the
  refusals (non-empty target, wrong passphrase, target with its own keys).
- **Run 2, this session's script:** `scripts/pg-migration-proof/proof.sh`, which covers what the drill
  does not: an install that has been through `rotate-kek` before the move, a PAT and MFA recovery codes
  on the target, a second `rotate-kek` and a DEK rotation on PostgreSQL, a PostgreSQL to PostgreSQL
  backup and restore, and the rollback. Result `SQLITE -> POSTGRESQL PROOF PASSED` in 290 s.

```
PROOF_PG_DSN_FILE=a.txt PROOF_PG_DSN_FILE2=b.txt scripts/pg-migration-proof/proof.sh
```

## The SQLite installation that was migrated

| Item | State |
|---|---|
| Users | admin (password + TOTP), carol (password + TOTP, 10 recovery codes), alice (one-time password); 3 users |
| Secrets | 24 (3 seeded + 1 with 2 versions + 20 filler), secret 1 has 3 versions; 1 share |
| Tokens | 1 personal access token, 1 machine identity with a token |
| Break-glass | enabled, one activation by carol |
| KEK | `rotate-kek` run once BEFORE the move (the migration uses the new passphrase) |
| Audit | 102 chained events, `verify-audit` VALID, a signed checkpoint exported off-host (`export-checkpoint`, `export-checkpoint-key`) |
| Rows | 25 non-empty tables, 389 rows ([table list](sqlite-to-postgres-proof-transcript.txt)) |

## Results in order

1. **Migration.** `admin backup` (32,649-byte archive) appended one `admin.backup_created` event to the
   SQLite source (the only write the procedure makes to it); `admin restore` into an empty PostgreSQL database
   took 1 s and its own `verify-audit` said VALID.
2. **Every row.** 80 of 80 tables equal. Not compared, by design: `secret_nodes.cache_epoch` and four
   `system_metadata` keys the target writes itself (listed in `scripts/migrate/migratecheck/main.go`).
3. **Audit chain.** `verify-audit` on PostgreSQL: VALID, 103 events, and VALID against the checkpoint
   exported from SQLite before the move. The only new event is `admin.restore_completed`; the source
   head (id 102) keeps its entry hash and the next row chains onto it. After the server ran on
   PostgreSQL (logins, a new secret): 143 events, VALID against the same pre-move anchor.
4. **Logins and tokens on PostgreSQL.** Admin and carol: password + TOTP. Recovery code #1 (consumed on
   SQLite): refused. Recovery code #2: accepted. The PAT and the machine token authenticate. Break-glass
   history unchanged. A new secret can be written.
5. **Keys.** Second `rotate-kek` on PostgreSQL: the previous passphrase is refused at start; all 24
   secret hashes equal. `encryption rotate` (DEK): all 24 hashes equal, PAT still works,
   `encryption validate` passes. Chain: 206 events, VALID (both `rotate_kek` events present).
6. **Backup and restore on PostgreSQL.** `admin backup` of the PostgreSQL instance, `admin restore` into
   a second empty PostgreSQL database: chain VALID (207 events = 206 + the backup's own event), all 24
   hashes equal, PAT and MFA login work.
7. **Rollback.** `keyorix.db` is byte-identical to its state right after the backup after every
   PostgreSQL phase (the SHA-256 is recorded in the transcript). Started again with the SQLite config:
   same 24 hashes, PAT and MFA login work, `verify-audit` VALID.

## Defects found (verification only: nothing was changed in the product)

- [#4922](https://github.com/keyorixhq/keyorix/issues/4922): after `rotate-kek`, `verify-audit` with a
  checkpoint key exported BEFORE the rotation says `Verdict: BROKEN` with the tamper message; the chain
  is intact (no key: VALID; key exported after the rotation: VALID, also with the old anchor). The
  re-export is not mentioned next to the export step in SELF_HOSTING.md. This hits any operator who
  follows "export an off-host anchor first" and rotates the KEK afterwards.
- [#4923](https://github.com/keyorixhq/keyorix/issues/4923): a PostgreSQL to PostgreSQL restore after a
  DEK rotation leaves `secret_versions.cache_epoch` at 0 where the source holds 1. Every other column of
  all 28 rows, ciphertext included, is identical (checked by comparing the canonical rows with that
  column stripped). `migratecheck` and the docs exempt only `secret_nodes.cache_epoch`, so a checksum
  comparison reports a false mismatch. The proof script accepts exactly this one difference, and only
  after the stripped rows are proven identical.

One run also failed on a local `dial tcp 127.0.0.1: can't assign requested address` while the server
started on PostgreSQL (exit 75, "dependency unavailable"); the database had answered the restore and
`verify-audit` seconds earlier and the identical re-run passed. Treated as local port exhaustion on the
Mac, not as a product defect; I could not read socket counts in the sandbox to confirm.

## Not proven

- **TLS `verify-full`.** [postgres-single-binary.md](postgres-single-binary.md) recommends it and the
  posture check flags `sslmode=disable`. The PostgreSQL available here serves no TLS, so every run used
  `ssl_mode: disable`. The move itself does not change the connection logic, but a `verify-full` target
  is untested: run `proof.sh` against a TLS PostgreSQL (pending e2e VM).
- **PostgreSQL 17.** The server was 16.16.
- **Published release binaries, containers and Helm.** Built from `main`, run natively; the
  `docker compose` and Helm variants are pending e2e VM.
- **Scale.** 389 rows here, 10,278 rows in the documented drill. For millions of rows see
  [backup-restore-scale.md](../operator/backup-restore-scale.md).
- **Older secret versions are not read back individually.** The API returns the current value; the
  other versions are covered by the per-row checksums of `secret_versions` (ciphertext equal), not by a
  decrypt of each.
- **Recovery after a migration on a live multi-replica install** and **a restore from an archive of an
  older release** (v1 format) were not exercised.
- **SQLite to PostgreSQL after a retention purge** is covered by the documented drill (run 1), not by
  `proof.sh`.
