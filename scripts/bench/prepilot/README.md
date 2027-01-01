# Pre-pilot measurement kit: PostgreSQL pool sizes (#3443) and SQLite fdatasync (#3442)

One command measures, on one quiet Linux machine, whether two PostgreSQL pool
defaults should change and how much `storage.database.fdatasync` gains on that
machine's disk. It writes the raw data of every cell plus a summary table that
applies the decision rule below. It changes no product default; every arm is a
server config file.

```sh
git clone https://github.com/keyorixhq/keyorix && cd keyorix   # at the commit to measure
sudo apt-get install -y golang-go python3 curl                 # any Go >= 1.21 (it fetches the pinned toolchain)
scripts/bench/prepilot/run.sh ~/prepilot-out                   # PG_MODE=apt by default, needs sudo
```

The script runs again with the same output directory after a break, a lost
SSH session or a reboot: finished cells are kept and skipped, the plan, the
binaries and the generated credentials are reused. Run it under `tmux` or
`nohup`. Nothing secret is needed on the server: the master password, admin
password, bootstrap token, database password and machine token are generated
on the machine at the first run and kept in `OUT/state/` (mode 0700). The
network is used only for apt, the Go toolchain and Go modules.

## What is measured, and what is not

| Question | Arms (server config) | Status before this run |
|---|---|---|
| #3443 request pool `max_open_conns` | 25 (default), 5, 10, 15 | PERF-6 single runs only: 10 → 1418 rps, 25 → 1283-1369 rps at 50 clients, inside the ~8 % noise of that rig. Never repeated, never interleaved. |
| #3443 native read pool `native_read_pool_max` | 8 (default), 16 (with request pool 25) | CONTENTION-1: at 50 clients reads wait on it for 14-17 % of blocked time (~5.6 ms mean); the rig was CPU-bound, benefit unproven. |
| #3442 lever 2: fdatasync | `fdatasync: false` (fsync, the default before 2026-12-31), `true` (the default since) | Measured on Linux (PERF-SQLITE-WRITES-NOV-1): writes +38 % (1 client) to +64 % (10/50 clients). Re-measured with this kit on ext4 (writes +30 to +36 %). The arms write the key explicitly, so they are unaffected by the default. The default was flipped on this evidence plus the power-cut runs (ADR-112, amendment 2026-12-31), not on speed alone. |
| #3442 lever 1: audit row in the mutation's own transaction | none: **dropped** | Done by #3297, #3367, #3394, #3482: `UpdateSecret` writes the audit row inside the mutation transaction (`internal/core/secrets.go`); measured 1.04-1.05 syncs per write request on Linux (NOV-1). |
| #3442 lever 3: write statements per request | none: **dropped** | A write is 4 write statements in one transaction and one commit (NOV-1); fewer statements cannot remove the commit, which is the cost. |
| #3442 WAL file reuse | none: **dropped** | SQLite already reuses the WAL after a checkpoint (no `journal_size_limit`, pinned by `factory_sqlite_journal_size_limit_test.go`); SQLITE-SYNC-1 found no gain from changing it. |

Notes on the arms:
- `native_read_pool_max` is capped at `max_open_conns` by the server
  (`internal/storage/factory_postgres.go`). So arm `req5` also runs the
  native pool at 5, and `native16` is tested with request pool 25 only.
- The audit durability stays at the product default of each backend
  (PostgreSQL `standard`, SQLite `strict`); `synchronous=FULL` on SQLite and
  `fsync`/`synchronous_commit`/`full_page_writes` on PostgreSQL are never
  touched. No arm can lose an acknowledged write or an audit row: pool size
  only changes queueing, and fdatasync is a full data sync (it skips only a
  timestamp update; power-cut runs on ext4 lost no acknowledged commit, see
  `docs/CONFIGURATION.md`, "Committing with fdatasync").
- PostgreSQL runs on the same machine with the memory and WAL settings of
  `docs/PERFORMANCE.md` ("Production PostgreSQL profile", scaled to
  `shared_buffers=1GB`) and `max_connections=200`.

## Workloads

All through the real HTTP API with a machine token (project_developer), against
a pool of `SECRETS=2000` secrets created at bootstrap:

- `read`: `GET /api/v1/secrets/{id}?include_value=true`, uniform over the pool
  (PERF-6 W2). Every read also commits its audit row.
- `write`: `PUT /api/v1/secrets/{id}` with a new value; each client updates its
  own disjoint slice of the pool, so version conflicts are not counted as
  errors (PERF-6 W4).
- `mixed`: each request is a read with probability `MIXED_READ_PCT=80`, else a write.

Clients: 10, 50 and 200 closed-loop clients (each sends its next request when
the previous one answered), over keep-alive connections.

## Protocol

- **Interleaved arms.** Within each repetition, each workload and each client
  count, every arm runs once, in an order shuffled per block with a fixed seed
  (`plan.py`). The arms of one comparison are adjacent in time, so drift (table
  growth, cache warmth, temperature) hits all arms alike.
- **5 repetitions** (`REPS`), each a fresh server start with the arm's config,
  `WARMUP=10s` not counted, then `DURATION=40s` measured. A request counts in the
  window it completed in.
- **A/A control.** Arm `aa` is a second copy of the baseline config, run
  exactly like the others. Its difference from `base` is the noise of the
  machine and the protocol.
- **Metrics per cell:** throughput (successful requests per second), p50, p95,
  p99, max, read and write p99 separately, errors by HTTP status.
- **Pinning.** The load client runs on the last quarter of the cores, the server
  and the database share the rest (`taskset`; override with `LOAD_CPUS`,
  `SERVER_CPUS`, `PG_CPUS`).

## Decision rule

Per (workload, clients) block the kit takes, for each repetition, the ratio
arm / base of the two adjacent runs, and uses the median over the repetitions.
The A/A noise of a question is the largest |aa/base - 1| over all its blocks,
for throughput and for p99 separately.

- A block **qualifies** when throughput gain > 5 % **and** > the A/A noise, p99
  is not worse (its rise ≤ the p99 A/A noise), and no error excess (below).
- A block **regresses** when throughput falls by more than max(5 %, noise), or
  p99 rises by more than max(5 %, p99 noise), or it has an **error excess**:
  errors exceed 1 % and the paired excess over the baseline (median of arm −
  base error rate over the repetitions) exceeds max(1 %, the A/A error noise).
  Errors the baseline has too (the server's own 429s, BENCH-429-1) appear in
  the base row and do not count against an arm.
- A lever is **adopted** only when at least one block qualifies and no block
  regresses; otherwise the default stays. Of several adoptable request-pool
  sizes the one with the largest median gain wins.
- If the A/A noise itself exceeds 10 %, the machine is not quiet enough and
  every verdict is KEEP (the summary says so).

`summary.md` prints this per arm and per block; `summary.tsv` has the same rows
for further analysis; `raw/*.json` are the cells; `logs/env.txt` records the
commit, kernel, CPU, file system, disk type and pinning of each start.

## Duration and machine

Default plan: 405 cells (PostgreSQL 6 arms × 3 workloads × 3 client counts × 5
repetitions = 270; SQLite 3 arms × 3 × 3 × 5 = 135). One cell takes the warmup,
the measured window and a server restart plus load-client start (measured at 3.7 s
per cell in a one-core smoke run): about 54 s, so about **4 h 5 min for
PostgreSQL and 2 h for SQLite, 6 h 5 min in total**, plus build, PostgreSQL setup
and bootstrap (about 5 minutes on 8 cores; 20 minutes on one shared core).
`QUESTIONS=pg` runs the PostgreSQL question alone.

Machine: one dedicated Linux host with at least 8 cores (16 is better: 200
clients plus the server plus PostgreSQL on 4 cores is CPU-bound, the problem of
the earlier rig), 16 GB RAM, a local NVMe or SSD (the fdatasync question
measures that disk, so network block storage answers a different question), 20
GB free. One host is enough: the load client is pinned to its own cores and
talks to the server over loopback; a second host would add network latency to
every request without changing the comparison.

Sharing: the run must have the machine to itself while it measures. It can run
before or after another job on the same server, not at the same time; the
A/A noise in the summary shows whether the machine was quiet. Results of one
machine are not comparable with another's; only the ratios inside one run are.

## Files

- `run.sh`: setup (PostgreSQL by apt or docker, build), bootstrap, the cell loop, the summary.
- `plan.py`: the arms (as data) and the interleaved plan.
- `kxbench/`: Go load client (`bootstrap`, `load`).
- `summarize.py`: the decision table.

Smoke run (proves the kit works, numbers mean nothing):
`PG_MODE=docker REPS=2 WARMUP=1s DURATION=3s CLIENTS="2 4" SECRETS=50 scripts/bench/prepilot/run.sh /some/dir`.
