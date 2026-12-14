# Sizing a Keyorix server

How to pick hardware, and how to check your pick on your own machine. This page
states **no throughput, latency or footprint figures**, the same rule as
[PERFORMANCE.md](PERFORMANCE.md): benchmark results depend on the host, the
storage and the workload, and a number copied from someone else's rig is a
guess about yours. Where a tier would need a measured figure, the table says
**not measured yet**. The sections below give what the code and the docs do
establish (limits, defaults, what costs what) and a procedure for measuring the
rest. [Status of every figure](#status-of-every-figure-on-this-page) says, for
each number that does appear, whether it is measured (and by what) or an
estimate. The benchmark that would fill the tier table (on UpCloud) has not
been run yet; this page is updated when its report exists.

## What decides the size

| Driver | Why it matters | Source |
|---|---|---|
| Storage backend | SQLite allows one writer at a time; PostgreSQL does not have that limit. | [PERFORMANCE.md](PERFORMANCE.md#connection-pool), [SELF_HOSTING.md](SELF_HOSTING.md#sqlite-write-contention-503--retry-after) |
| Audit writes | Every secret read writes an audit row, so the write path, not the read path, is the steady load. | [PERFORMANCE.md](PERFORMANCE.md#production-postgresql-profile) |
| Audit durability | `strict` waits for a disk sync on every audited read; `standard` (the PostgreSQL default) does not. SQLite runs `strict` only. | [specs/fast-audit-mode.md](specs/fast-audit-mode.md) section 0 |
| Connection pool | Defaults: 8 open connections for SQLite, 25 for PostgreSQL. | [PERFORMANCE.md](PERFORMANCE.md#connection-pool) |
| Disk | Holds the database, its WAL and the audit log; the audit table grows with every read. | [AIRGAP_RUNBOOK.md](AIRGAP_RUNBOOK.md) |

## Tiers

Pick the tier from your workload (how many secrets, how many readers, how often
they read), then confirm it with the procedure further down.

| | Small | Medium | Larger |
|---|---|---|---|
| Intended use | One team, a few services, occasional reads | Several teams, services reading at startup and on rotation | Many services reading continuously, multiple replicas |
| Backend | SQLite | SQLite or PostgreSQL | PostgreSQL |
| CPU | not measured yet | not measured yet | not measured yet |
| RAM | not measured yet | not measured yet | not measured yet |
| Disk | not measured yet | not measured yet | not measured yet |
| Expected requests/s | not measured yet | not measured yet | not measured yet |
| Idle footprint | not measured yet | not measured yet | not measured yet |

What can be said without a measurement:

- **SQLite** is a single-node choice. Concurrent writers queue, and the server
  answers `503` with `Retry-After` under write contention; see
  [SELF_HOSTING.md](SELF_HOSTING.md#sqlite-write-contention-503--retry-after).
  Because every audited read is a write, a read-heavy workload meets that limit
  sooner than the request rate alone suggests. Stay on SQLite for the small
  tier; move to PostgreSQL when you see those `503`s or need more than one
  replica.
- **PostgreSQL** carries the medium and larger tiers. Size its memory to the
  database host, not to the example values in
  [PERFORMANCE.md](PERFORMANCE.md#production-postgresql-profile), and give the
  WAL volume room for `max_wal_size`.
- **Audit write cost** is the difference between the two durability levels in
  the table in [specs/fast-audit-mode.md](specs/fast-audit-mode.md) (section 0
  describes what each level promises; section 8 records one measurement on one
  rig, which is evidence for the change, not a sizing figure). On your hardware
  the gap is set by your disk's sync latency, so measure it (below) before
  choosing `strict` for a high-read workload.

## Status of every figure on this page

| Figure | Where | Status | Source |
|---|---|---|---|
| 8 open connections, SQLite default | What decides the size | **measured**, on one rig: real server over HTTP, 30 s runs, 4 vCPU, plus `BenchmarkPoolSize`; 8 against the old 25 did more total work and roughly halved read p99 | PERF-2, #2631; summarised in the comment above `DefaultSQLiteMaxOpenConns` in `internal/storage/factory_pool.go`. The result tables are **not in the repository**, so this page cannot cite a report file |
| 25 open connections, PostgreSQL default | What decides the size | **measured**, same runs: 10, 25 and 50 were within noise for reads, 25 was best for writes | same |
| Every CPU, RAM, disk, requests/s and idle-footprint cell | Tiers | **not measured yet** | the UpCloud benchmark, a later task |
| Audit `strict` against `standard` cost | Audit write cost | no figure on this page; one measurement on one rig is in [specs/fast-audit-mode.md](specs/fast-audit-mode.md) section 8, as evidence for that change, not a sizing figure | n/a |

No figure on this page is an estimate. The two pool defaults are the only measured numbers, and
both are defaults chosen from a measurement on a 4 vCPU rig, not a promise about your host. The
per-replica connection total in the next section is arithmetic on those defaults, not a measurement.

## PostgreSQL connection budget for multiple replicas

Every replica opens its own pools, so the connections add up across replicas, and PostgreSQL
refuses a connection past `max_connections` minus `superuser_reserved_connections` with SQLSTATE
53300 ("too many clients"). The rule:

```text
replicas x connections per replica  +  headroom for admin, psql and backup sessions
        <=  max_connections - superuser_reserved_connections
```

**Connections per replica** is `storage.database.max_open_conns` (25 by default on PostgreSQL)
plus 4 for the scheduler lock pool, 8 for the named lock pool and the native read pool
(`storage.database.native_read_pool_max`, 8 by default, never more than `max_open_conns`): 45 with
the defaults. A stock PostgreSQL has `max_connections = 100` and `superuser_reserved_connections = 3`,
so 97 usable slots: two replicas on the defaults use 90 and fit, three use 135 and do not. Count
every replica that can run at once, including the extra pods of a rolling update. Leave room for the
sessions you open yourself (`psql`, `pg_dump`, a monitoring exporter): if the replicas take every
slot, you cannot connect to fix it either.

**Two ways to fit:**

1. **Lower the pools.** Reduce `storage.database.max_open_conns` and, if needed,
   `storage.database.native_read_pool_max`, until the rule holds. For example, three replicas and
   10 slots of headroom on 97 usable slots leave 29 connections per replica: `max_open_conns: 15`
   with `native_read_pool_max: 2` is 15 + 12 + 2. A smaller pool makes requests wait for a free
   connection instead of failing them at the server; measure the effect on your own workload (below). The lock pools are
   not configurable.
2. **Raise `max_connections`** on the PostgreSQL server (a restart, and more memory per backend),
   or put a pooler in front; see [postgresql-poolers.md](postgresql-poolers.md) for what each
   mode requires.

**Declare the replica count.** Set `security.auth_rate_limit_fallback.replicas` to the number of
replicas you run (it also divides the in-memory rate-limit fallback between them). A server cannot
see its siblings, so the startup warning multiplies by this number; left unset it counts one
replica and only checks a single process.

**What the signals mean.** At start-up, a line beginning `WARNING: PostgreSQL connection budget
exceeded` names the three numbers (connections per replica, replicas, the server's usable slots)
and both fixes. At run time, `keyorix_db_pool_too_many_clients_total` counts connection attempts
PostgreSQL refused with 53300; any increase means requests that needed a new connection failed.
Such a request is answered `503` with `Retry-After` and the error code `storage_unavailable` on
every REST endpoint (gRPC: `Unavailable` with the reason `storage_unavailable`), not `500`;
the refused statement was not run, and retrying once connections free up is safe for a request that changes nothing; a request that makes several writes on separate connections may have applied an earlier one, so check before repeating it. The server also logs
`PostgreSQL refused a connection with SQLSTATE 53300` with the same numbers, at most once a minute
however many attempts fail, so use the counter, not the log, to see how often. Alert on a non-zero
rate and apply one of the two fixes above.

## Measure on your own hardware

1. **Fix the workload.** Decide the mix before you test: secrets read per
   second, how many distinct secrets, how many concurrent clients, how many
   writes (rotations, creates). The audit write per read is part of every read.
2. **Run the same load at each candidate size**, with the backend and audit
   durability you plan to use, long enough for the database to reach its steady
   state (checkpoints and WAL recycling included). Change one thing per run.
3. **Watch the server's own metrics** at `/metrics`
   ([SELF_HOSTING.md](SELF_HOSTING.md#8-metrics-prometheus)):
   `keyorix_http_requests_total` for the achieved rate and status mix (watch for
   `503` on SQLite) and `keyorix_http_request_duration_seconds` for latency at
   the percentiles you care about.
4. **Watch the host**, with your platform's tools: the server process's memory
   (the container or cgroup limit, if you run one), CPU, disk write rate and
   sync latency of the volume that holds the database and WAL, and the
   database's own size growth per day at your read rate.
5. **Record the idle footprint** separately: start the server with no clients,
   let it settle, and note its memory and CPU before you add load. Idle
   footprint is what you pay for every replica, loaded or not.
6. **Size with headroom** over the highest rate you measured, and re-measure
   after upgrades and after any change to audit durability, pool size or
   replica count.

## Related

- [PERFORMANCE.md](PERFORMANCE.md): the connection pool, the PostgreSQL profile,
  audit durability.
- [SELF_HOSTING.md](SELF_HOSTING.md): deployment, metrics, SQLite contention.
- [AIRGAP_RUNBOOK.md](AIRGAP_RUNBOOK.md): what has to be backed up, which drives disk needs.
