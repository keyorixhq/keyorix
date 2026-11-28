# Operational drills

Every drill runs the real `keyorix-server` and `keyorix` binaries (no mocks, no container engine)
in a throw-away directory under `$DRILL_ROOT` (default `.scratch/drills`). Shared helpers are in
`lib.sh`; `load.sh` is a library for the drills that need background traffic.

Backends are chosen with `DRILL_BACKEND=sqlite` (default) or `DRILL_BACKEND=postgres`. PostgreSQL
drills read the URL of an EMPTY database from the file named by `DRILL_PG_DSN_FILE` (and
`DRILL_PG_DSN_FILE2`, `DRILL_PG_DSN_FILE3` where the table says so). A drill needs no `psql`:
without it, `tools/pgsql.go` stands in.

No drill (`kill9-soak.sh` included) drops or recreates the PostgreSQL database between runs: a
drill holds only the DSN, not an admin role. Give every run a fresh EMPTY database (`kpg dsn <db>`
then `kpg drop <db>`, or `DROP`/`CREATE DATABASE`). Re-running against a used database starts from
its old rows and the old audit chain, which the drills do not expect. The TOTP anti-replay memory in `lib.sh`
(`totp_fresh`) is per secret and lives in the run's directory, so it does not carry over either.

Exit status: 0 = every check passed (or the whole drill had nothing to run and said so),
non-zero = a check failed (`DRILL FAILED: ...` on stderr). A leg that is not covered on the
selected backend prints one line, `SKIP <backend>: <reason>`, and the drill goes on.
`DRILL_BACKEND=postgres` with no `DRILL_PG_DSN_FILE` prints `SKIP postgres: ...` and exits 0.

| Drill | Backends covered | Runtime | What it proves |
| --- | --- | --- | --- |
| `accept-loss.sh` | sqlite, postgres (step 6, the host witness file, is SQLite only: `SKIP postgres`) | a few minutes | A deleted audit row reads BROKEN; `admin audit accept-loss` refuses a wrong id, writes nothing without `--confirm`, then seals the gap (SEALED, never valid); the seal survives `rotate-kek`, an unfinished acceptance is resumed on the new key, a garbled seal record stops the audit key transition |
| `upgrade.sh` | sqlite, postgres | about 2 min with the two builds | The previous release's data boots under the new binary, startup log matches `docs/UPGRADING.md`, seeded data and logins survive, the audit chain stays VALID and grows; then rollback by restore: the backup taken with the old binary before the upgrade is restored into the old binary (PostgreSQL: public schema emptied first, as upgrade-rollback.md 4B says), login, a decrypted secret and `verify-audit` VALID work, the post-upgrade write is gone |
| `backup-restore.sh` | sqlite, postgres (needs `DRILL_PG_DSN_FILE2`; the tamper leg also `DRILL_PG_DSN_FILE3`, else `SKIP postgres`) | under 2 min | `admin backup` then `admin restore` into a fresh target: restore's own audit check passes, `verify-audit` against an off-host checkpoint anchor is VALID, the server boots on the restored data (logins, secrets, shares, machine token), the post-backup write is absent; a tampered archive, a non-empty target and a stale backup over a newer database are refused |
| `key-rotation.sh` | sqlite, postgres (needs `DRILL_PG_DSN_FILE2`) | several minutes | Offline DEK rotation (dry run, refusal beside a live server, confirm), a rotation killed with SIGKILL leaves readable data, KEK rotation (old passphrase refused, new one works, the pre-rotation backup still restores), and provider migration password, file, password; data and audit chain intact throughout |
| `kek-archive.sh` | sqlite, postgres | about 2.5 min | An archive taken before `rotate-kek`, restored in place after it (`docs/security/incident-response-plan.md` 8.1): with the NEW passphrase it is refused at the unwrap, with the OLD one and no `--allow-rollback` it is refused as a rollback (nothing changes either time); with both it restores, `verify-audit` is VALID, the override is audited and the host is back on the OLD key set (OLD passphrase starts, NEW is refused, the later write is gone); the archive taken after the rotation needs the NEW passphrase the same way. On PostgreSQL the last restore also needs `--allow-rollback` (ids, not rows, are compared, and the id sequence is not rewound) |
| `recover-admin.sh` | sqlite, postgres | about 3 min | The lost-admin runbook (`docs/operator/j5-lost-admin.md`): `admin recover-admin` is refused beside a live server, with a wrong recovery key and with a username instead of the email; with the real key (stdin) it prints a one-time password with its expiry, the audit chain is VALID offline and grew; after the restart both pre-recovery sessions (CLI, API) and the old password are refused, the one-time password opens a setup session that can only enrol MFA and change the password, the last step ends it, a normal login then needs the new password and a code, the audit trail shows `admin.recover_admin` and the end of setup, the seeded data and the machine token are untouched and the chain is VALID |
| `break-glass.sh` | sqlite, postgres | about 3 min | Break-glass (`docs/operator/break-glass-runbook.md` section 1): a member without secret access cannot activate before enrolling MFA; a 30 s activation makes the same read work, a review of an active grant is 400; with no admin action the read is denied after the lifetime and the list says `expired`; the activator's own review is 403, a second admin's is 200 and a repeat is refused; a 48 h request is capped at `max_ttl`, an admin revokes it and the read is denied at once; the audit trail holds `break_glass.activated`, `role.assigned`, `break_glass.revoked`, `role.removed`, `break_glass.reviewed`, the compliance report counts 0 active of 2 and `verify-audit` is VALID. The product has no pre-approval step: the second person reviews after the grant ends |
| `disaster.sh` `kill9` | sqlite, postgres | a few minutes | SIGKILL under four writers three times: restart needs no `--force`, every acknowledged write survives, the audit chain verifies |
| `disaster.sh` `pgdown` | postgres only (`SKIP sqlite`; needs `DRILL_PG_DSN_FILE2` or `DRILL_PG_DSN_FILE`) | under 2 min | PostgreSQL going away never yields a success read or write and no request hangs (a write refused during the outage is absent after the restart); the server stops itself on the lost presence lock (`INV-STORAGE-session-advisory-lock-loss`) without a panic; restarted against the returned database it serves and accepts writes |
| `disaster.sh` `diskfull` | sqlite only (`SKIP postgres`) | under 2 min | With writes failing like ENOSPC (`ulimit -f`), the server refuses them with a clear log line, keeps what it has and hands out no secret value whose audit row could not be written; after space returns everything works and the chain verifies |
| `rotation-under-load.sh` | sqlite, postgres | under 2 min | `rotate --confirm` beside a live, loaded server is refused without disturbing it; across stop, rotate, start every failed request lies inside the stop-to-healthy window; every acknowledged write reads back, `encryption validate` passes and the chain is VALID |
| `kill9-soak.sh` | sqlite, postgres | several minutes | The server process killed with SIGKILL at random points (every 4th during start-up) under read/write/delete load: each restart needs no operator, `verify-audit` is VALID after every kill, every acknowledged write reads back (`SOAK_SEED` replays a run); on SQLite every answered read kept its `secret.read` audit row (`SOAK_AUDIT_DURABILITY=standard` runs it with read audits on the `synchronous=NORMAL` connection, ADR-112 Amendment 7); the database itself is not killed |
| `selftest.sh` | none (no server; helper functions and a static scan of these scripts) | seconds | `verify_audit`, `totp_fresh` and the SKIP/exit-status contract above behave; no `cmd \| grep -q` under `pipefail` |

`internal/statemap` `TestDrillScripts_BackendSwitchHasPostgresBranch` fails when a drill script
switches on `DRILL_BACKEND` towards SQLite with no Postgres branch anywhere in the same file, prints a
hand-written "skipped" line, or is missing from this table. The switch check is per file, not per
switch: one Postgres branch anywhere in a script satisfies every SQLite switch in it. The switch
rule would not have caught accept-loss failing on Postgres (that script already had Postgres
branches; the gap was a missing `psql`, and on main the guard went red only on its "skipped" line and
the missing README row); only running the drills on Postgres shows that.
