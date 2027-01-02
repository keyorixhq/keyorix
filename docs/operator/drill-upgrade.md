# Upgrade drill

`scripts/drills/upgrade.sh` rehearses an upgrade on a throwaway instance, with
real binaries, on SQLite or PostgreSQL. Run it before you upgrade a production
install, and whenever you change anything the upgrade path touches (migrations,
key handling, the audit writer).

## Which check proves which hop

Two targets exercise an upgrade, and they prove different hops. Neither covers
the other's:

| Target | From -> to | What it proves |
|---|---|---|
| `scripts/drills/upgrade.sh` (this drill) | Any two releases you give it; the recorded published hops are v0.96.3 -> v0.97.0 and v0.97.0 -> main | Real binaries, SQLite or PostgreSQL, seeded data, audit chain, old-binary refusal on a raised schema epoch |
| `make e2e-smoke-upgrade` | The previous minor's last patch (the tag in `defaultUpgradeFromReleaseTag`; v0.97.0 until a later release moves it) -> the build at HEAD | The API smoke sweep on a database the previous release created and HEAD migrated in place |

`KEYORIX_E2E_UPGRADE_FROM_TAG` points `make e2e-smoke-upgrade` at another
release, but `UPGRADING.md` §1a allows no skipped minor, so a tag older than the
previous minor is not a supported hop. A hop between two published releases, such
as v0.96.3 -> v0.97.0, is proved by this drill, not by `make e2e-smoke-upgrade`, and `scripts/airgap-e2e.sh` proves
backup and restore, not an upgrade.

What it does:

1. Provisions an instance with the **old** `keyorix-server` (`admin init`,
   `admin encryption init`, `admin migrate`) and starts it.
2. Seeds data through the CLI: an admin with MFA enrolled, two projects, three
   secrets (one with three versions), a second user, a share, a machine identity
   with a token and a role; the audit history is whatever those calls wrote.
3. Checks everything on the old release (MFA login, every secret decrypts to the
   seeded value, versions, share, machine token reads, `admin verify-audit`),
   then stops it.
4. Starts the **new** binary on the same data directory or database and checks
   the same list again, writes a new secret, stops it, and runs
   `admin verify-audit` with the new binary. The audit trail must have grown and
   must verify.
5. Starts the old binary on the migrated data once more. If the new release
   raised the compatibility floor above the old binary's schema epoch, the old
   binary must refuse to start and exit 1 with `database declares a minimum
   compatible schema epoch of F (database schema epoch N), above this binary's
   schema epoch M ... Refusing to start (ADR-101)` (see `UPGRADING.md` §6q and §7).
   A database with a newer epoch but no recorded floor gets `database schema epoch
   N is newer than this binary's schema epoch M` instead. The drill only checks for
   the words `schema epoch`, so either message passes. If the two releases share an
   epoch, the old binary starts and the drill says so.
6. Rolls back by restoring the backup taken with the old binary before the upgrade
   ([upgrade-rollback.md](upgrade-rollback.md) 4B), with the **old** binary:
   - It first tries in place, over the migrated data, with `--overwrite-existing
     --allow-rollback` (plus `--replace-existing-data` when the old binary has that
     flag). A v0.97.0 or newer binary refuses to restore over a database that holds
     data without `--replace-existing-data`, and refuses outright over data a newer
     server has started against (ADR-126 DEK rotation protocol); the drill accepts
     that refusal only with its documented text. Any other failure of the restore fails
     the drill.
   - After the ADR-126 refusal it restores into a fresh data directory (PostgreSQL: the
     `public` schema emptied first), which is the documented path for a v0.97.0 binary.
     A restore of the archive with the new binary's `--anchor-dir` must refuse an
     archive behind the post-upgrade anchor and name the anchor file.
   - The restored data must be the pre-upgrade data, not just a restore that exited 0:
     `admin verify-audit` on it is `VALID` against an anchor and checkpoint key that the
     old binary exported just before the backup (so the restored chain starts with the
     pre-upgrade chain), and the chain holds the backup's events plus only the restore's
     own one or two (`admin.restore_completed`, and `admin.restore_rollback_override` on
     an in-place `--allow-rollback`). The drill counts the backup's events before the
     backup runs, because `admin backup` itself appends `admin.backup_created` after it
     takes its snapshot. Then the old binary starts on it, the seed checks pass again and
     the secret written after the upgrade is gone.

Run it:

```sh
# build the old release and the build under test
git worktree add ../keyorix-old v0.96.1        # or any clone checked out at the old tag
go build -C ../keyorix-old -o /tmp/keyorix-server-old ./server
DRILL_OLD_SERVER_BIN=/tmp/keyorix-server-old scripts/drills/upgrade.sh

# PostgreSQL: an EMPTY database; the URL is read from a file, not from argv
DRILL_BACKEND=postgres DRILL_PG_DSN_FILE=./pg-dsn.txt \
DRILL_OLD_SERVER_BIN=/tmp/keyorix-server-old scripts/drills/upgrade.sh
```

Environment: `DRILL_SERVER_BIN` / `DRILL_CLI_BIN` (binaries under test; default
is to build this checkout), `DRILL_ROOT` (work area), `DRILL_KEEP=1` (keep the
work area after a pass; it is always kept after a failure, with the server logs).
The master passphrase, admin password and database password are generated or read
per run and travel in the environment or in 0600 files, never on a command line.
The drill drives both server versions with the *current* CLI: the point is the
server's data and behaviour across the upgrade, and the older CLI cannot take its
password from the environment.

The last line is `UPGRADE DRILL PASSED`; any failed check prints
`DRILL FAILED: <what>` and exits non-zero.

## Last run

v0.96.1 to main, SQLite and PostgreSQL 16: every check passed. The new binary
logged the audit index rebuild on PostgreSQL and (PostgreSQL only) the
`audit durability: standard` line described in `UPGRADING.md` §6c. The v0.96.1
binary started on the migrated data (the two releases shared schema epoch 2).
That run predates the floor. Main now records schema epoch 21 with compatibility floor 16
(`UPGRADING.md` §6q, §6zzo, §6zzp; v0.97.0 itself is epoch 10, floor 3; the epoch grows with
releases, `internal/storage/factory_schema_epoch.go` has the current value), so a v0.96.x
binary must refuse in step 5.

Re-run against main `ecd5ce7c1` (2026-10-22, e2e VM), SQLite and PostgreSQL 16, with the
`keyorix-server` binaries taken from the published v0.96.1 and v0.96.3 images: all four
runs of `upgrade.sh` passed, including step 5. A separate run recorded what the old binary does
on the upgraded database (`system_metadata` read `schema_epoch` 5, `schema_min_compatible_epoch` 3):

- `keyorix-server` (start): exit 1, no listener, and it logs
  `failed to initialize core service: failed to initialize storage: failed to migrate database:
  database declares a minimum compatible schema epoch of 3 (database schema epoch 5), above this
  binary's schema epoch 2 (floor recorded at <time>, <n>s ago) -- ... Refusing to start (ADR-101)`.
  It prints the same text on every attempt.
- `keyorix-server admin migrate` on the old binary: the same refusal, exit 1.
  `admin validate` and `admin verify-audit` still work (exit 0, `Verdict: VALID`).
- Nothing changes: the per-table checksums, row counts, schema and key files are identical
  before and after the refused starts and the `admin` commands. The main binary then starts
  and serves the data as before.
- The way back is a restore of the backup taken before the upgrade (`UPGRADING.md` §7).
  With the old binary it restored into a fresh target, and in place over the upgraded database.
  In place on PostgreSQL the database had to be emptied first
  (`DROP SCHEMA public CASCADE; CREATE SCHEMA public;`), and the restore ran with
  `--overwrite-existing --allow-rollback` (without flags it is refused). Secrets decrypted
  afterwards, and `admin verify-audit` said `VALID`. The post-upgrade secret was gone, as expected.

Release to release, v0.96.1 → v0.96.3 with the binaries from the published images, SQLite
and PostgreSQL 16 (2026-10-22): every check passed, including a DEK rotation before the
upgrade. Both releases are epoch 2, so v0.96.1 started on the upgraded data and served it.
The rollback paths that came out of that run, including restoring the pre-upgrade backup
in place, are in [upgrade-rollback.md](upgrade-rollback.md).

## v0.97.0 -> main (2026-12-08), SQLite

The published `keyorix-server_darwin_arm64` of v0.97.0 (checked against its `checksums.txt`) as the old
side, a plain `go build` of main (`da6f67caf`) as the new side, natively on a laptop.

```sh
DRILL_OLD_SERVER_BIN="$BIN/keyorix-server_darwin_arm64" DRILL_SERVER_BIN="$BIN/server-main" \
DRILL_CLI_BIN="$BIN/keyorix-main" scripts/drills/upgrade.sh
```

Result: every check passed, ending `UPGRADE DRILL PASSED`. The rollback leg:

```
==> rollback 4B, in place: the OLD binary restores over the migrated data (--overwrite-existing --allow-rollback --replace-existing-data)
    ok: in-place restore refused with the documented ADR-126 text (upgrade-rollback.md 4B)
==> rollback 4B, documented path: restore into a FRESH data directory (PostgreSQL: emptied database)
==> restore --anchor-dir with the NEW binary refuses an archive behind the anchor
    ok: refused, names anchors/anchor-post-upgrade.json
    ok: fresh-target restore finished; its own verify-audit said VALID
==> the restored audit chain starts with the pre-upgrade chain
    ok: restored chain = pre-upgrade chain (42 events, anchored) + 1 restore event(s)
==> start the OLD binary on the restored data and verify the seed
    ok: post-upgrade write is absent: the recovery point is the pre-upgrade backup
```

The main database of that run (`da6f67caf`) recorded DEK rotation protocol 4 (main records 5 today,
`internal/encryption/rotation_protocol.go`); the v0.97.0 binary implements 2, so the in-place
restore is refused even with all three flags. The same drill with the script as it was before the
rollback leg handled that (`7f29fc1e2`) ends `DRILL FAILED: admin restore of the pre-upgrade backup
with the old binary failed`, with the populated-database refusal as the cause.

The leg still fails when the restore itself fails: with the backup archive truncated to 200 bytes just
before the in-place restore the drill ends `DRILL FAILED: in-place restore with the old binary failed
with a message other than the documented ADR-126 refusal` (`read manifest: unexpected EOF`), and with
only the fresh-target restore's archive truncated it ends `DRILL FAILED: admin restore into a fresh
target with the old binary failed`. Both exit 1.

## v0.96.3 -> v0.97.0 (2026-12-02), SQLite

Previous release `v0.96.3` (`b9ef49625`) to published release `v0.97.0` (`2695b6f52`), natively
on a laptop (no container engine). Both `keyorix-server` binaries and the v0.97.0 CLI were
built from the tags with plain `go build` (so `--version` prints `dev`); the drill script is
the one on main (`a2cbc32eb`).

```sh
go build -o "$BIN/server-v0.96.3" ./server        # in a clone at v0.96.3
go build -o "$BIN/server-v0.97.0" ./server        # in a clone at v0.97.0
(cd cli && GOWORK=off go build -o "$BIN/keyorix-v0.97.0" .)

DRILL_OLD_SERVER_BIN="$BIN/server-v0.96.3" DRILL_SERVER_BIN="$BIN/server-v0.97.0" \
DRILL_CLI_BIN="$BIN/keyorix-v0.97.0" scripts/drills/upgrade.sh
```

Result: every check passed, ending `UPGRADE DRILL PASSED` (106 s). The steps, in order:

```
==> verify the seed on the OLD release          (v0.96.3)
    ok: admin MFA login
    ok: 3 secrets decrypt to the seeded values (secret 1 at its latest version)
    ok: secret 1 still has its 3 versions
    ok: share intact
    ok: machine token still authenticates and reads
==> pre-upgrade backup with the OLD binary (server stopped; the rollback leg restores it)
    ok: archive 19695 bytes
    ok: verify-audit VALID (inst, 70 chained events)
==> start the NEW binary on the OLD data        (v0.97.0, in place)
    ok: no error lines at startup
==> verify the seed on the NEW release
    ok: (the same five checks)
==> write after the upgrade
    ok: post-upgrade write + read
==> verify-audit with the NEW binary
    ok: verify-audit VALID (inst, 87 chained events)
    ok: audit trail grew: 70 -> 87 chained events
==> downgrade probe: the OLD binary on the migrated data
    ok: old binary refused the migrated database with the schema-epoch message
==> rollback: restore the pre-upgrade backup into the OLD binary (4B)
    ok: restore finished; its own verify-audit said VALID
==> start the OLD binary on the restored data and verify the seed
    ok: (the same five checks)
    ok: post-upgrade write is absent: the recovery point is the pre-upgrade backup
    ok: verify-audit VALID (inst, 80 chained events)
```

The v0.97.0 start logged the one-off audit index build (`audit index build: creating
idx_audit_events_event_time_id ... done in 0s` and three more indexes), `INFO: audit
durability: strict` and the first checkpoint (`Audit checkpoint written: #2 head=77 events=77`);
no error line. The 80 events after the rollback are the 70 restored ones plus the logins and
reads of the verification itself.

A second run of the same drill, with `keyorix audit verify` (the CLI, against the running
server) and the `system_metadata` schema rows read at three points, also passed. Only those
read-outs differ from `upgrade.sh`:

| point | `keyorix audit verify` | `schema_epoch` / `schema_min_compatible_epoch` |
|---|---|---|
| v0.96.3 before the upgrade | `VALID`, 69 chained events, 0 unchained, head id 69 | 2 / 2 |
| v0.97.0 after the in-place upgrade | `VALID`, 85 chained events, 0 unchained, head id 85; "every row through id 77 re-hashed" (the whole pre-upgrade history, under the new binary) | 10 / 3 |
| v0.96.3 after the rollback | `VALID`, 80 chained events, 0 unchained | 2 / 2 |

The old binary's refusal on the migrated data is the ADR-101 floor (3 is above its epoch 2); the
way back is the restore the drill performs, and the epoch rows above show it returns the
database to 2 / 2.

That in-place restore (`--overwrite-existing --allow-rollback` over the migrated database) worked
because the old binary was v0.96.3. It does not work with a v0.97.0 or newer binary as the old
side: that binary refuses to restore over a database that holds data (`the restore target
database holds data ... restore refuses to replace it with --overwrite-existing alone`), the
rule this run predates, and the drill failed on it with `PREV=v0.97.0` (#5237). Since then the
rollback leg passes `--replace-existing-data` where the old binary has it and falls back to a
fresh data directory when the old binary refuses with the ADR-126 text; see the v0.97.0 to main
run above.

## v0.96.3 -> v0.97.0 (2026-12-02), PostgreSQL

The same two binaries and drill script as the SQLite run above, against an empty PostgreSQL
database (the URL in a 0600 file passed as `DRILL_PG_DSN_FILE`, removed afterwards; the
database was dropped at the end):

```sh
DRILL_BACKEND=postgres DRILL_PG_DSN_FILE=./pg-dsn.txt \
DRILL_OLD_SERVER_BIN="$BIN/server-v0.96.3" DRILL_SERVER_BIN="$BIN/server-v0.97.0" \
DRILL_CLI_BIN="$BIN/keyorix-v0.97.0" scripts/drills/upgrade.sh
```

Result: every check passed, ending `UPGRADE DRILL PASSED` (106 s). This run also had the
`keyorix audit verify` and `system_metadata` read-outs (the drill itself is unchanged
otherwise). What differs from SQLite:

```
    ok: log carries the 6c audit durability line            (v0.97.0 start, UPGRADING.md 6c)
    ok: verify-audit VALID (inst, 69 chained events)        (pre-upgrade backup, v0.96.3)
    ok: verify-audit VALID (inst, 86 chained events)        (v0.97.0 after the post-upgrade write)
    ok: audit trail grew: 69 -> 86 chained events
    ok: public schema emptied (documented step for a v0.96.x restore)
    ok: restore finished; its own verify-audit said VALID
    ok: post-upgrade write is absent: the recovery point is the pre-upgrade backup
    ok: verify-audit VALID (inst, 78 chained events)        (v0.96.3 after the rollback)
```

| point | `keyorix audit verify` | `schema_epoch` / `schema_min_compatible_epoch` |
|---|---|---|
| v0.96.3 before the upgrade | `VALID`, 68 chained events, 0 unchained, head id 68 | 2 / 2 |
| v0.97.0 after the in-place upgrade | `VALID`, 84 chained events, 0 unchained, head id 84; "every row through id 76 re-hashed" | 10 / 3 |
| v0.96.3 after the rollback | `VALID`, 78 chained events, 0 unchained | 2 / 2 |

Audit chain continuity across the upgrade: the chain verified from the first row to the head
under v0.97.0 after the v0.96.3 rows were written (the full re-walk covers rows 1 to 76, all
written by v0.96.3), and the head moved forward from 68 to 84 without a gap or an unchained
event. The old binary again refused the migrated database with the schema-epoch message, and
in-place restore needed the emptied `public` schema, as in `upgrade-rollback.md` 4B.

Not covered by this run: the container image and kind variants (pending e2e VM).

## v0.96.3 -> v0.97.0 with the published release binaries (2026-12-02), SQLite and PostgreSQL

The two runs above used binaries built from the tags. This run uses the files a customer
downloads: the `darwin/arm64` assets of the GitHub releases, so `--version` prints the real
version and commit. The drill script is the one on main; nothing else differs.

| asset | release | SHA-256 |
|---|---|---|
| `keyorix-server_darwin_arm64` | v0.96.3 (`b9ef496`) | `a878e1378dfc12b9dfc5513c59445fad8f36ce687349c63d75232f35077f9bfa` |
| `keyorix-server_darwin_arm64` | v0.97.0 (`2695b6f`) | `d0bccc621dbc8a42343c0dc6b854238932c3c2cec3adbe9e793dab0b38e3737c` |
| `keyorix_darwin_arm64` (CLI) | v0.97.0 | `c734865fadcc31876ba83dd8dd05bfb881a8c091cdf3b1a09b9e3162d7bc61ae` |

Each hash matches the line in that release's `checksums.txt` and the digest GitHub shows for
the asset. For both tags, the certificate in `checksums.txt.pem` names
`.github/workflows/release.yml@refs/tags/<tag>` and `checksums.txt.sig` verifies over
`checksums.txt` against that certificate's key (`openssl dgst -sha256 -verify`). **The full
cosign check (certificate chain to Fulcio, Rekor entry) was not run:** the host that serves the
Sigstore trust root was not reachable from the machine used. Run it from a connected host as in
[verifying-releases.md](verifying-releases.md) step 1; until then treat these assets as
checked for integrity and for what the certificate claims, not for who signed.

To repeat it (the drill needs the scripts of a checkout of main, which no tag contains).
Both tags below are v0.97.0 or earlier, so they have no `checksums.txt.sigstore.json` and the
`.sig`/`.pem` pair is their only signature. For a tag after v0.97.0 add
`checksums.txt.sigstore.json` to the `for f in` list and also run the bundle check of
[verifying-releases.md](verifying-releases.md) step 1 (`cosign verify-blob --new-bundle-format --bundle`):

```sh
TAG=v0.97.0; OLD=v0.96.3; P=darwin_arm64; B=https://github.com/keyorixhq/keyorix/releases/download
for t in $OLD $TAG; do
  mkdir -p dl/$t
  for f in checksums.txt checksums.txt.sig checksums.txt.pem keyorix-server_$P; do curl -fsSLo dl/$t/$f $B/$t/$f; done
done
curl -fsSLo dl/$TAG/keyorix_$P $B/$TAG/keyorix_$P
# step 1 of verifying-releases.md for each tag (cosign verify-blob on a private copy of checksums.txt;
# V_OLD and V_TAG are the $V directories of that step), then check against THOSE verified copies:
(cd dl/$OLD && grep " keyorix-server_$P\$" "$V_OLD/checksums.txt" | shasum -a 256 -c)
(cd dl/$TAG && grep -E " keyorix(-server)?_$P\$" "$V_TAG/checksums.txt" | shasum -a 256 -c)
chmod +x dl/*/keyorix*

DRILL_OLD_SERVER_BIN=$PWD/dl/$OLD/keyorix-server_$P DRILL_SERVER_BIN=$PWD/dl/$TAG/keyorix-server_$P \
DRILL_CLI_BIN=$PWD/dl/$TAG/keyorix_$P scripts/drills/upgrade.sh
# PostgreSQL: the same with DRILL_BACKEND=postgres DRILL_PG_DSN_FILE=./pg-dsn.txt (an EMPTY database)
```

Result, both backends: every check passed and the last line was `UPGRADE DRILL PASSED`. In the
order the drill runs them (the `/health` wait is inside the server start of each step):

| step | SQLite | PostgreSQL 16 |
|---|---|---|
| seed on v0.96.3: admin with MFA, 2 projects, 3 secrets (one with 3 versions), 2 users, a share, a machine token | ok | ok |
| v0.96.3 reads everything back; `admin verify-audit` VALID | ok, 70 chained events | ok, 69 |
| `admin backup` with v0.96.3 before the upgrade | ok, archive taken | ok |
| v0.97.0 `admin validate` on the old data, then start in place, no error line in the log | ok | ok, plus the `audit durability: standard` line (UPGRADING.md §6c) |
| login, all 3 secrets decrypt, versions, share, machine token on v0.97.0 | ok | ok |
| write and read back a new secret on v0.97.0 | ok | ok |
| `admin verify-audit` with v0.97.0; trail grew | VALID, 70 -> 87 | VALID, 69 -> 86 |
| v0.96.3 started on the migrated data | refused with the `schema epoch` message | refused, same message |
| rollback: restore the pre-upgrade backup with v0.96.3 (on PostgreSQL after emptying `public`, as in [upgrade-rollback.md](upgrade-rollback.md) 4B) | ok, restore's own verify-audit VALID | ok, same |
| v0.96.3 on the restored data: login, secrets, versions, share, machine token | ok | ok |
| the post-upgrade secret is gone (the recovery point is the backup) | ok | ok |
| `admin verify-audit` with v0.96.3 after the rollback | VALID, 80 chained events | VALID, 78 |

The event counts equal those of the tag-built runs above (SQLite 70 -> 87 -> 80, PostgreSQL
69 -> 86 -> 78), so the published binaries behave as the ones built from the tags. Not covered: container
images and the Helm/kind variants (pending e2e VM), and Linux binaries (this ran on
macOS/arm64).
