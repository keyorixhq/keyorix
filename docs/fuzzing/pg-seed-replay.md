# PostgreSQL seed replay

The committed fuzz seeds (the `f.Add` seeds and `testdata/fuzz/<Target>` entries) replay
on every PR on SQLite only. This script replays the seeds of every target that can run
on PostgreSQL against a real PostgreSQL, so a seed that behaves differently per backend
is caught by a plain test run, with no fuzzing involved.

- Script: `scripts/fuzz/pg-seed-replay.sh`
- Target list: `scripts/fuzz/pg-seed-replay.targets` (`<package dir>|<Fuzz function>`)

## Oracle

A target passes when `go test -run '^<Target>$'` exits 0 on the PostgreSQL backend **and**
the replay was real. The script fails closed on everything that would otherwise look green:

| Status | Meaning | Counts as |
|---|---|---|
| `PASS` | exit 0, at least one seed replayed (`seeds=N`); does not by itself prove PostgreSQL was used (see below) | pass |
| `FAIL` | the target's own assertion failed (first lines of the cause are printed) | failure |
| `TIMEOUT` | the target ran past the per-target cap (default and maximum 60 s) | failure |
| `SKIP` | every seed skipped on PostgreSQL (for example a role without SUPERUSER) | failure; `--allow-skip` reports it without failing |
| `EMPTY` | exit 0 but no seed replayed | failure |
| `NOPG` | the log carries the explicit `KEYORIX_TEST_PG_DSN not set` marker although the DSN is set | failure |
| `INFRA` / `BUILD` | PostgreSQL unreachable or gone mid-target, or the test binary did not build | infrastructure error, exit 3, run aborted |
| `NOTRUN` | skipped because the run aborted or the total budget (default 600 s) was used up | failure (or infrastructure error with it) |

What `PASS` does not prove: that a target actually opened PostgreSQL. `NOPG` catches only
the explicit marker, which a target prints when the DSN is unset, so it cannot fire while
the script exports the DSN. A target whose helper stops reaching PostgreSQL and carries on
with SQLite would stay `PASS`. PostgreSQL reach rests on list membership, checked by
`--check-list`: every listed package's tests must reference `KEYORIX_TEST_PG_DSN`,
`pgdsn.`, `fuzzworld.` or `pgcanary.` (`NOPGREF` otherwise). That is a package-level
reference check, not per-target proof; a per-target check (for example the delta of
`pg_stat_database` transactions around each target) is not implemented.

Exit codes: `0` all passed, `1` at least one target failed, `2` usage, `3` infrastructure
error. A PostgreSQL that disappears is detected by a TCP probe of the DSN host and port
after a failing target; it is never reported as a target failure.

Replay mode only: the test binary runs with `-test.run`, never `-test.fuzz`, so no input
is mutated and no corpus file is written. Output is deterministic (status, package,
target, seed count); timings go to `$OUT/timings.tsv`, the actions to `$OUT/actions.log`,
and the full log of every failing target stays in `$OUT` (default `.scratch/pg-seed-replay`).
Each package's test binary is built once and reused for its targets.

## Running it

CI-shaped, with any PostgreSQL the DSN points at (the role must be allowed to create
schemas or databases; a superuser is needed for the targets that set
`session_replication_role`):

```sh
KEYORIX_TEST_PG_DSN='postgres://user:pass@127.0.0.1:5432/postgres?sslmode=disable' \
  scripts/fuzz/pg-seed-replay.sh
scripts/fuzz/pg-seed-replay.sh --only 'FuzzCrossReplica'   # extended regex on "<pkg> <Target>"
scripts/fuzz/pg-seed-replay.sh --list                       # selected targets
scripts/fuzz/pg-seed-replay.sh --check-list                 # every listed target still exists
```

Maintainer machine, with `kpg`: `scripts/fuzz/pg-seed-replay.sh --kpg <db name>` creates
the database with `kpg dsn` and drops it on exit. In a sandboxed session `kpg` only works
as a standalone command, so run `kpg dsn <db>` yourself, export the DSN as
`KEYORIX_TEST_PG_DSN`, run the script, then `kpg drop <db>`. A kpg role is not a
superuser: use `--allow-skip` there; the skipped targets are listed as not exercised.

Run time is about 5 minutes on a laptop (builds included); the budget is 10 minutes.

## How the list was derived

Same search as `docs/fuzzing/pg-seed-sweep.md`: fuzz functions in packages that open a
PostgreSQL backend when `KEYORIX_TEST_PG_DSN` is set (directly, through `fuzzworld`,
`pgdsn`, `pgcanary`, or the package's shared world), cross-checked against the
`scripts/fuzzing/targets.d` entries that say they need PostgreSQL. A target belongs in
the list if its seeds reach PostgreSQL. `--check-list` enforces only that the package's
tests reference PostgreSQL; the status column does not detect a target that silently stops
reaching it (see "What `PASS` does not prove").

Not in the list, on purpose:

- targets that need a cluster or containers (`scripts/e2e/mp1`), or only talk to a
  hostile fake server (`fuzz/thirdparty/pgx`);
- `server/admin` `FuzzBackupRestoreRoundTrip`: its five seeds run both backends and need
  about 65 s together, over the 60 s cap. Run it by hand if needed;
- pure-parser targets that never open a database, for example `internal/rotation/quote`
  `FuzzPostgresQuoting` and `internal/config`
  `FuzzResolvePostgresConnConfig_PasswordCannotChangeConnection` (their seeds replay
  identically with no DSN).

What this does not cover: mutation (that is the fuzz campaigns' job), targets whose
seeds are not committed, and any PostgreSQL version other than the one the runner uses.
`--check-list` catches a renamed or deleted listed target but cannot discover a new
PostgreSQL-capable target; adding one is a one-line edit of the targets file.

## CI job (draft)

> **Not installed: needs Andrei, `.github/**`.** This YAML is a proposal and lives only in
> this document. No workflow file is written or changed by this change.

```yaml
name: pg-seed-replay
on:
  schedule:
    - cron: "17 3 * * *"
  workflow_dispatch:
  pull_request:
    paths:
      - "scripts/fuzz/pg-seed-replay.*"
      - "**/testdata/fuzz/**"
permissions:
  contents: read
concurrency:
  group: pg-seed-replay-${{ github.ref }}
  cancel-in-progress: true
jobs:
  replay:
    runs-on: ubuntu-latest
    timeout-minutes: 20            # script budget is 10 min; this only bounds a hung runner
    services:
      postgres:
        image: postgres:16
        env:
          POSTGRES_USER: keyorix   # the image's POSTGRES_USER is a superuser
          POSTGRES_PASSWORD: keyorix123
          POSTGRES_DB: keyorix
        ports:
          - 5432:5432
        options: >-
          --health-cmd "pg_isready -U keyorix -d keyorix"
          --health-interval 5s --health-timeout 5s --health-retries 12
    env:
      KEYORIX_TEST_PG_DSN: "host=localhost port=5432 dbname=keyorix user=keyorix sslmode=disable password=keyorix123"
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0
        with:
          go-version: "1.27.5"
          cache: true                       # module and build cache, key = go.sum hash
          cache-dependency-path: go.sum
      - name: Target list still matches the tree
        run: scripts/fuzz/pg-seed-replay.sh --check-list
      - name: Replay seeds on PostgreSQL
        env:
          OUT: ${{ runner.temp }}/pg-seed-replay
        run: scripts/fuzz/pg-seed-replay.sh
      - name: Keep the logs of failing targets
        if: failure()
        uses: actions/upload-artifact@v4   # pin to a SHA like the other steps when installed
        with:
          name: pg-seed-replay-logs
          path: ${{ runner.temp }}/pg-seed-replay
          retention-days: 7
```

Notes for whoever installs it:

- No `--allow-skip`: on the service container's superuser a skip is a real finding.
- It never sets `-fuzz`, so it writes no corpus and needs no cache of fuzz inputs; the
  only cache is setup-go's module and build cache (key from `go.sum`).
- It is a separate job, not a step of an existing matrix leg, so a PostgreSQL outage
  (exit 3) is visible as an infrastructure failure of this job only.
- Whether it should be a required check is a decision for the owner of `.github/**`; as a
  nightly plus path-filtered job it blocks nothing.
