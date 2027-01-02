# Long soak: two weeks of one server under steady traffic

This kit runs one Keyorix server with PostgreSQL for two weeks under constant,
realistic traffic and answers one question: **does anything that should stay
flat grow, and does anything that should grow grow faster than the data it
keeps?** It is an endurance test. It does not measure speed, and no number it
produces is a performance claim (see [Limits](#limits)).

| file | what it does |
|---|---|
| `install.sh` | installs the server under test (host mode) or a trial instance (trial mode) and bootstraps the soak data |
| `kxsoak/` | the generator and the offline tools: `kxsoak bootstrap`, `load`, `verify`, `report` |
| `collect.sh` | samples the server and its database once a minute into plain text; enforces the stop conditions |
| `trial.sh` | the rehearsal on one machine (about 100 minutes), including deliberately broken builds |

Build the tool with `go build -o kxsoak ./scripts/longsoak/kxsoak` (it needs
nothing but the standard library).

## What the existing tools already prove

None of these runs longer than a few hours, and none combines the shipped binary
with TLS, PostgreSQL and constant-rate mixed traffic while tracking resources
over time. That combination is the gap this kit fills.

| tool | proves | does not prove |
|---|---|---|
| `scripts/fuzzing/soak` → `server/soak` (`TestSoak`, `KEYORIX_SOAK=smoke\|long`) | after a seeded mix of 15 request kinds and an idle drain, goroutines, fds, in-use DB connections and temp files return to baseline and no new goroutine stack remains; five planted leaks are caught | in-process `httptest` server, not the shipped binary or unit; no TLS; closed-loop workers, not a constant rate; SQLite unless a DSN is given; 2 h at most in practice; nothing outside the Go runtime (the database server, the kernel) is measured; schedulers, gRPC and machine identities not covered |
| `scripts/powercut-pg/soak.sh` | after real power cuts (dm-flakey) every audit commit acknowledged under strict durability survives; chain, `pg_amcheck`, WAL replay and `e2fsck` clean | crash consistency, not endurance: storage-level audit writes, no HTTP, no TLS, seconds per cycle, no resource tracking |
| `scripts/edge/crash-soak.sh` (`TestEdgeCrashSoak_SQLite`) | the built binary on SQLite survives SIGKILL at random points, also during start-up: acknowledged writes survive, audit verifies, every disclosure has its audit row | SQLite only, plain HTTP, process crash not power loss, minutes long, no resource tracking |
| `scripts/drills/kill9-soak.sh` (+ `drills/load.sh`) | the server restarts healthy after each kill (optionally PostgreSQL too); no request fails outside a kill-to-healthy window; acknowledged writes read back; answered reads are audited | recovery, not endurance: a few secrets in a tight loop, minutes long, no RSS/fd/DB-size tracking |
| `server/http` `TestSoakBoundedGrowth` (+ `FuzzSoakOperationSequence`, oracle tests) | second-half slopes of goroutines, fds, heap and DB+WAL bytes per record stay under thresholds; audit chain valid; a probe request does not drift against a control | in-process, no TLS, schedulers not wired, 1500 operations by default |
| `scripts/bench/prepilot` (`kxbench`), `scripts/edge/footprint.sh`, `scripts/hw/run-matrix.sh` | throughput and latency at fixed pool sizes; binary size and idle RSS against a budget; host thermals under a build workload | speed or a snapshot, not endurance; plain HTTP; no growth over time |

## The long run

Two servers, each on its own machine with PostgreSQL on the same host, driven by
one generator on a third machine:

- **light** at about 1 request per second: time-driven work (schedulers,
  checkpoints, session expiry) dominates;
- **heavy** at the rate that keeps server plus database at 50–60% of one core,
  found by a ramp on the same kind of machine (`trial.sh` step `ramp`):
  request-driven work dominates. CPU is not the only limit: where audit commits
  or writes queue on the disk, the server stops keeping up well below that CPU
  share. The ramp therefore also stops at the first step the generator could
  not fully send or whose mean latency passed 100 ms and ten times that of the
  first step, and then takes the highest rate below it (`ramp.tsv` records
  which limit applied).

A quantity that grows on both at the same rate **per day** follows time; one that
grows at the same rate **per million requests** follows requests. The report
classifies every growing quantity this way. Target size: 1 core and 2 GB per
server machine, server and database together.

### Install (each server machine)

Debian 13, as root:

```sh
KXI_BIN=./keyorix-server KXI_KXSOAK=./kxsoak KXI_NAME=light \
KXI_TLS_NAME=<DNS name the generator uses> KXI_PUBLIC_URL=https://<that name> \
  scripts/longsoak/install.sh host
```

It turns unattended upgrades and the apt timers off, installs PostgreSQL and
creates a local role and database (peer authentication over the Unix socket),
runs `keyorix admin init --storage-type postgres`, encryption init and
migrations, and starts the server once with a bootstrap token to create the
soak data: 200 secrets (`KXI_SECRETS`), 8 machine identities with one token
each (`KXI_MACHINES`), the admin login. The generator needs
`/var/lib/keyorix/soak-state.json` and `/var/lib/keyorix/certs/server.crt`; copy
both to the generator machine (the state holds credentials: keep it 0600), then
delete the state and `/var/lib/keyorix/install-secrets/admin_password` (the same
admin password) from the server. The master password ends in
`/etc/keyorix/master-password`, where the unit expects it, and the bootstrap
token is deleted. The installer waits until the started unit answers on its
port: "active" alone is not enough, because a refused key exits within a second
and the unit does not restart on that exit (status 78). The unit is
`deploy/edge/keyorix-server.service`, **installed unchanged**; TLS on 443 comes
from the configuration plus `net.ipv4.ip_unprivileged_port_start` (the unit runs
as the `keyorix` user), written to `/etc/sysctl.d/60-keyorix-soak.conf`. The
audit checkpoint interval is `KXI_CHECKPOINT` (default 24h, the product default).
Audit is never turned off.

The server listens on 0.0.0.0:443 (and gRPC on 9090, the configuration
default), with `require_mfa: false` and unattended upgrades off for the two
weeks. The admin password is random and the host should be dedicated; allow
inbound traffic only from the generator's address (host firewall or security
group).

Changes to the generated configuration, each checked after the edit: listen
port and host, the PostgreSQL DSN, `require_mfa: false` for the soak admin
(a soak cannot answer TOTP prompts for two weeks), and `audit_checkpoints.schedule`.

### Load (the generator machine)

```sh
kxsoak load -target light=light.json@1 -target heavy=heavy.json@<rate> \
  -out ./load -seed 20270102
```

- **Constant rate, open loop.** Requests start on a fixed schedule whether or
  not earlier ones have answered, so a slow server meets the same offered load.
- **Mix, parts per thousand:** read 664, list 60, versions 50, update 80,
  rotate 20, create 15, delete 5, audit read 40, login 2, denied by role 62,
  denied token 2. Writes change the values of existing secrets, so the number
  of secrets stays level while versions, audit and access logs grow. Writes go
  through lanes that each own a share of the secrets and send one write at a
  time, so the ledger knows the order of writes to every secret; there are
  enough lanes for one write a second each. A request the generator could not
  send (every lane or read slot busy) is counted as `saturated`, apart from
  server errors; a phase with many of them did not offer the stated mix.
- **Connections:** mostly kept open; `-new-conn-pct` (default 5%) of requests
  go on a new connection with a full TLS handshake.
- **Ledger outside the server:** every write's value and outcome is appended to
  `NAME/ledger.tsv` before and after it is sent. A write whose answer was lost
  is recorded **unknown**; `verify` resolves it to present or absent, and a
  value that is neither the old nor the new one fails the run (never
  half-written). Each ledger line carries the run tag, so a generator restarted
  into the same `-out` keeps the writes of both runs apart and `verify` checks
  them all.
- **A lost connection is survived:** a request that fails on the network is
  logged and the schedule goes on. A `/health` round that fails on every target
  at once is a break of the generator's own network (`breaks.tsv`) and is kept
  apart from the servers; a target failing alone for `-down-after` (10 min) is
  down, and its load stops.
- **Latency** is recorded at the client (`NAME/load-minutes.tsv`) and, from the
  server's own histogram, by the collector. Only the server side judges drift;
  the client side includes the network and the generator.
- **Traffic** is counted on the generator's connections, TLS records and
  handshakes included: `NAME/traffic.tsv` has bytes in, bytes out and
  connections opened per minute.
- One generator drives both servers; run it on a machine with at least 2 cores.

### Collect (each server machine)

`collect.sh` runs next to the server (as root, e.g. as a systemd unit) and
appends one line per minute to `collect.tsv`: RSS, threads, fds, CPU ticks,
goroutines, heap, pool use and waits, request counts by class, the server's
latency histogram, scheduler runs and durations, database size, audit rows,
live versions and access logs, sessions, WAL position, PostgreSQL connections
and RSS, and disk use. Server journal lines for checkpoints, re-walks, errors
and panics go to `events.tsv`. Size: one line of about 250 bytes a minute, so
about 0.4 MB a day per server; `events.tsv` grows only with checkpoint,
re-walk, error and panic lines (a few KB a day in a clean run).

**Stop conditions:** free disk under `KXC_STOP_FREE_PCT` (15%) or the server
down. The collector writes `STOPPED` and stops the unit; nothing is ever
restarted, and sampling goes on so that what happened is kept. The shipped unit
has `Restart=always`, so "down" includes any restart: the collector watches the
unit's restart count and stops the unit at the first one rather than let a
crash pass as a 30-second gap.

### Verify (any time, from the generator)

```sh
kxsoak verify -state light.json -ledger ./load/light [-full]
```

Reads every secret the ledger touched at a modest rate while the server keeps
serving, checks each against its last acknowledged value (resolving unknowns),
asks for the incremental audit verdict, and with `-full` starts a full audit
re-walk as a background job and waits for it. The server is never stopped.
Result: `verify-<time>.txt`, first line PASS or FAIL.

### Report (offline, after or during the run)

```sh
kxsoak report -server light=./light/collect -server heavy=./heavy/collect \
  -load ./load -out ./report
```

Writes `report.md` and `index.html` with SVG graphs on a time axis and on a
request axis, checkpoints and re-walks marked. It gives:

- growth of every quantity after warm-up (`-warmup`, default 1 h) per day and
  per million requests, with standard error and spread; quantities that must
  stay flat are listed apart from the data-driven ones, and a flat one with a
  significant rise is flagged **UNEXPECTED GROWTH**;
- the light/heavy classification: follows requests, follows time, or mixed;
- server-side p50/p99 in the first and the last window;
- every checkpoint and re-walk, with the scheduler's mean and longest run;
- errors by kind, generator breaks apart from server errors, and gaps in the
  samples;
- a 14-day projection for each data-driven quantity, and the traffic in GB,
  per request, as mean bandwidth and projected to 14 days.

## Scheduled work that the trial must cross

Two audit jobs run on periods longer than a short test:

| setting | default | when it runs | cost |
|---|---|---|---|
| `audit_checkpoints.schedule` | 24h | first tick 24h after start (or after the last checkpoint on a restart), then every interval; writes a signed checkpoint of the chain head | walks the audit rows written since the previous checkpoint |
| re-walk (no own setting: `schedule` × 7 segments) | 168h | every tick re-hashes 1/7 of the chain, so the whole chain once a week; a chain under 100 000 rows is walked whole on every tick | grows with the total chain length; the report gives the mean and the longest tick, and in the trial every tick ended well inside its 2-minute interval |

The long run keeps the defaults, so it sees 14 checkpoints and two full
re-walks. `trial.sh` shortens the interval to 2 minutes (re-walk every 14), and
the report shows each tick's moment and the longest tick's cost.

A default install runs nine schedulers (`keyorix_scheduler_runs_total` on
`/metrics`); besides the checkpoint: audit-owed backfill, license clock and
license file every minute, recover-admin alert every 10 minutes, login-attempt
prune every 15, anomaly detection every hour (first pass jittered within the
first hour), MFA step-up grant prune and break-glass review reminder every 6
hours. All but the anomaly pass and the license jobs also run once at start. The
trial crosses every one of them except the second run of the two 6-hour jobs,
which only the long run reaches. Retention purge, data retention, reminders, auto-rotation and the
compliance digest run only when configured and stay off in the soak.

## Disk, audit rows and traffic for 14 days

Measured in the trial with the default mix, after warm-up, per million requests
served (both rates gave the same figures within a few percent, and all of them
follow requests, not time):

| quantity | per million requests | 14 days at one request per second (1.21 M requests) |
|---|---|---|
| database size | about 0.7 GB | about 0.85 GB |
| audit rows | about 0.85 M | about 1.0 M |
| access-log rows | about 0.8 M | about 1.0 M |
| traffic, both directions, TLS included | about 3 GB (about 2.7 KB in, 0.4 KB out per request) | about 3.7 GB |
| generator output (`ledger.tsv`, `load-minutes.tsv`) | about 12 MB | about 15 MB |

Multiply the last column by the chosen rate. WAL is held near `max_wal_size` by
PostgreSQL's own checkpoints and does not grow with the run. The collector adds
about 0.4 MB a day whatever the rate. Size the data disk so that the projected
database, plus the operating system and the 15% the collector keeps free, fits
with room to spare; `kxsoak report` prints the same projection from the run's own
data, and the daily reports show whether the real slope matches.

One core and 2 GB is enough for both phases by CPU and memory: the server stayed
far below one core, its resident memory and PostgreSQL's stayed a small fraction
of 2 GB. What limits a small server is the disk. Every audit event is committed
before the request that caused it is answered, so the audit writer waits on the
disk's flush latency, and a disk with slow flushes stops keeping up long before
the CPU is busy. The ramp stops there (see "The long run"); on a new machine run
the ramp before picking the heavy rate rather than assuming a CPU target is
reachable.

## Trial (one machine, about 100 minutes)

```sh
KXT_ROOT=/var/tmp/soak-trial KXT_BIN=./keyorix-server KXT_KXSOAK=./kxsoak \
  KXT_PLANTS="plantfd=./server-fd-leak plantmap=./server-map-leak" \
  scripts/longsoak/trial.sh
# copy $KXT_ROOT off the machine, then:
scripts/longsoak/trial.sh cleanup
```

The trial makes its PostgreSQL socket directory world-writable (`0777`) and
uses `trust` authentication, so any local user of the machine gets database
superuser: run it only on a throwaway machine.

It needs passwordless sudo, docker and systemd. It checks the free disk, creates
a fixed-size loop-mounted file system for everything (the size limit is real,
and clean-up is one unmount), then: the CPU ramp on a throw-away instance; light
for 30 minutes; heavy for 30 minutes at the ramp's rate; each `KXT_PLANTS`
binary for 10 minutes at the heavy rate; the reports. Each phase gets a fresh
server and database, an online `verify -full` three minutes before its end, and
its own collector.

Run nothing else that writes to the same disk during a trial. In one trial,
package installs on the same disk coincided with every burst of audit appends
passing their 10-second bound, and with none outside those windows; the server
refused the affected reads with 503 rather than serve them unaudited. The report shows this as
errors in the load output and the server journal, but a window disturbed this
way is not a clean measurement.

A trial instance differs from the long run on purpose, so that several fit on
one machine: it runs as the invoking user under a transient systemd unit (not
the shipped unit) on a high port; PostgreSQL runs in a container with its socket
in the instance directory (`sslmode=disable` over the Unix socket, the only mode
there; `max_wal_size` 128MB); the gRPC port is moved; the server and the
database share `KXT_SERVER_CPU` with memory limits of 1280M and 768M; the
checkpoint interval is 2 minutes.

**Planted faults.** To show that the report finds what it exists to find, build
the server with a deliberate fault (never committed), for example a middleware
that opens `/dev/null` on every request and never closes it, or one that adds a
1 KiB entry to a global map on every request, and pass it in `KXT_PLANTS`.
Each gets its own report (`report-NAME/`), which must name the fault as
unexpected growth of `fds` or of `rss_kb`/`heap_inuse_bytes`.

## Limits

- **Endurance, not speed.** The rates are set to load a machine steadily, not to
  find its ceiling. No throughput or latency figure from a soak is a
  performance claim, and none leaves the test.
- **One server, no failover.** Replication, HA locking across replicas and
  failover are not exercised.
- **No edge or IoT claim.** The run uses a small cloud-style server with
  PostgreSQL; it says nothing about SQLite, ARM boards or intermittent power.
- **Host mode of `install.sh` is exercised only in a systemd-booted Debian 13
  container**, not on a real host: the shipped unit byte-identical, the server
  as user keyorix on 443, an online verify passing, and a `kill -9` making the
  collector stop the unit before systemd restarts it. systemd credentials do not
  work inside a container, so there `LoadCredential=` was replaced by a
  test-only drop-in that hands over the same file; the credential path on a real
  host is first exercised by the long run itself.
