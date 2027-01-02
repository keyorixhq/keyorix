# Running Keyorix on edge and industrial devices

> **Scope.** Single-box installs on small or remote hardware: Raspberry Pi-class
> boards, industrial PCs in factory cabinets, unattended sites, and networks
> with no internet access. This page does not repeat the reference material; it
> tells you which choices matter on such a device and links to where each one
> is specified. Config keys named here exist in
> [CONFIGURATION.md](CONFIGURATION.md); if one does not match your version,
> that file is authoritative. Nothing here is a performance claim: sizing is
> given in qualitative terms only.

## 1. Which build and which backend

- **Binary.** Release builds exist for Linux on `amd64` and `arm64`
  ([RELEASING.md](../RELEASING.md)). A Raspberry Pi needs a 64-bit OS to run the
  `arm64` build. Every shipped component (server, air-gapped server, CLI,
  `migrate`, the Kubernetes operator, `keyorix-k8s-sync`, `keyorix-mcp`) also
  compiles and links for 32-bit `linux/arm` (armv7); that build is not
  published or run in CI, so on a 32-bit board you build it yourself
  (`scripts/edge/cross-build.sh`) and treat it as unproven until you have run
  your own commissioning on it. There is nothing to cross-compile in C: all
  builds are `CGO_ENABLED=0`, and SQLite is the pure-Go `modernc.org/sqlite`
  driver ([ADR-048](adr-048-cgo-free-sqlite-driver.md)), so a Go toolchain on
  any machine is enough. On a device that runs no cloud connectors or cloud KMS, use
  the `keyorix-server-airgap` binary: the cloud SDKs are compiled out, which
  gives a smaller binary and SBOM
  ([ARCHITECTURE.md](ARCHITECTURE.md#full-vs-air-gapped-build-profiles)).
  Configuring a compiled-out backend fails closed.
- **Backend: SQLite (`storage.type: local`) is the edge default.** One process,
  one file, no database server to patch, monitor or keep running on a small
  board. PostgreSQL is the right choice only if the edge site already operates
  one (see [§3](#3-using-postgresql-at-the-edge)).
- **No outbound traffic is required.** The core product needs no internet access;
  the backup, restore and audit-verify flow runs in a container with
  `--network none` in `scripts/airgap-e2e.sh`
  ([AIRGAP_RUNBOOK.md](AIRGAP_RUNBOOK.md)). Features that talk to other systems
  (SSO, SIEM, webhooks, connectors) are off until you configure them.

## 2. SQLite on the edge: strict audit durability by default

On SQLite the audit commit waits for the disk sync (`strict`) unless you set
`audit_durability: standard`. That setting relaxes only successful secret-read
audits, which then commit on one dedicated `synchronous=NORMAL` connection;
secret writes, revocations, rotations and their audit rows always wait for the
disk sync. On an edge box that can lose power, `standard` can lose a tail of
read-audit rows written since the last disk sync, with no time bound, so keep
`strict` unless reads are the bottleneck
([hardening guide §5a](security/hardening-guide.md#5a-audit-durability-levels),
ADR-112 Amendment 7, [spec](specs/fast-audit-mode.md)).

For an edge device this is the right trade. Power is the failure you actually
expect, and `strict` is the level where an audit entry that was committed
before a secret was returned survives that failure. The server also sets
`journal_mode=WAL`, `synchronous=FULL` and `foreign_keys=ON` on every
connection; there is nothing to tune ([PERFORMANCE.md](PERFORMANCE.md#sqlite-settings)).

```yaml
storage:
  type: local
  database:
    path: /var/lib/keyorix/keyorix.db   # on the device's durable volume
    require_existing_path: true         # after first start: never silently create an empty DB
    # audit_durability is not settable to anything but strict on SQLite;
    # leave it unset or write `strict`.
```

`require_existing_path: true` (set it once the database exists) stops a
missing or unmounted data volume from turning into a fresh, empty
installation that looks healthy
([CONFIGURATION.md](CONFIGURATION.md#storage)).

## 3. Using PostgreSQL at the edge

PostgreSQL defaults to `audit_durability: standard`. Here the audit commit does
not wait for the disk sync, which is a reasonable default for a data centre
with a UPS-backed host or replicated block storage. Edge sites are the
opposite case: power and the volatile write cache are usually not under your
control. **If an edge install uses PostgreSQL, set `strict`:**

```yaml
storage:
  type: postgres
  database:
    audit_durability: strict
```

The levels, as specified in [PERFORMANCE.md](PERFORMANCE.md#audit-durability)
(ADR-112 Amendment 3) and the
[hardening guide](security/hardening-guide.md#5a-audit-durability-levels):

| | `strict` | `standard` (PostgreSQL default) |
|---|---|---|
| Before the secret is returned | audit row committed **and synced to disk** | audit row committed; the disk sync is not awaited |
| Audit write fails | request fails | request fails |
| Server process crash (`kill -9`, OOM, panic) | loses nothing | loses nothing |
| OS crash, power loss, PostgreSQL crash | loses nothing | up to ~600 ms (3 × `wal_writer_delay`) of audit entries, as a tail |
| Hash chain after a crash | intact | intact: a lost tail, never a gap or a fork |
| Backends | PostgreSQL, SQLite (SQLite's only level) | PostgreSQL only |

Non-audit writes (secret writes, revocations, rotations) commit durably at
both levels. Keep `standard` only where the host is shut down cleanly on power
loss or sits on storage you know does not lose acknowledged writes. You can
confirm the level in effect from the start-up `INFO` line, `keyorix-server
admin validate`, and `GET /api/v1/system/info` (`security.audit_durability`).

## 4. Power loss: what to expect

With `strict` (always on SQLite):

- A secret that was returned to a client has a committed, synced audit row.
  Nothing a client was told succeeded is lost.
- A request interrupted by the power cut has no audit row and its client never
  got the secret; the client retries after the device is back.
- The audit hash chain is intact after reboot. Run `keyorix-server admin
  verify-audit` after any unclean shutdown you care about.
- SQLite in WAL mode recovers on the next open; there is no manual repair
  step.

How this is tested, and what that does not cover:

- `scripts/edge/crash-soak.sh` runs the real server on SQLite under mixed
  create / update / delete / read traffic, `kill -9`s it at random points
  (including during start-up), restarts it with nothing but its config and
  environment, and checks that it comes back with no manual step, that every
  write the server acknowledged is still there, that `admin verify-audit`
  reports the chain valid on the files exactly as the kill left them, and that
  every value that was returned has its audit row.
- Last full run (2026-10-23, e2e VM, 4 writers): 222 `kill -9` cycles on
  `strict`/FULL in two runs (182 + 40; 55 of them killed during start-up),
  with no lost acknowledged write, no missing audit row, a valid chain after
  every kill, and a plain restart each time (about 0.6 to 1 s to healthy). The
  first run was meant to be 200 cycles and was cut at 182 by the script's own
  `go test` timeout: cycles slow down as the database grows (about 48,000
  secrets and a 2.5 GB database by then), so budget time and `/tmp` space for
  a long soak. A test-only build with `_synchronous=NORMAL` (not shipped; the
  DSN has no such option) also passed 50 of 50, as did 50 of 50 on FULL.
  That is expected and says nothing about NORMAL being safe: a process kill
  never drops the OS page cache, so `kill -9` cannot tell the two apart.
- `kill -9` stops the process, not the disk. It exercises the "server crash"
  case, not a power cut; a power-cut run needs a device that drops unsynced
  writes and has not been done yet.
- The audit row for a create, update, delete or restore is written in the same
  transaction as that change, so a crash cannot leave an acknowledged change
  with no audit row. Reads are not affected: their audit row is committed
  before the value is returned. The soak fails on a missing row by default;
  `--lenient-mutation-audit` only logs it.

What the software cannot do for you:

- **Storage that acknowledges writes it has not made durable** (some SD cards,
  USB adapters and cheap SSDs without power-loss protection) can defeat any
  fsync-based guarantee. This is a property of the medium, not of Keyorix. Use
  industrial-grade storage with power-loss protection for anything audit
  evidence depends on, and avoid SD cards for the data volume where you can.
- **Flash wear.** Every committed read writes an audit row, so a busy device
  writes steadily. Choose media rated for sustained writes, and keep the audit
  retention you need in view when you size the volume ([§5](#5-sizing-guidance)).
- **A UPS or supercapacitor with a clean-shutdown signal** reduces how often
  you rely on crash recovery at all. It is worth having; it is not a
  substitute for `strict`.
- A rollback of the whole volume (restoring an old image onto the device)
  rewinds history, including revocations. See [§6](#6-backup-and-restore).
- **The file system can need a repair at boot.** On ext4, a power cut can
  leave the file system journal damaged when the disk saves a 4 KB block in
  parts, and the system then needs `fsck` at boot before the volume can be
  used. This was seen once in 85 simulated power cuts on a disk that honours
  flushes, in an image without `fsck` in its initramfs, and not in 120 further
  cuts with it; how often it happens on real hardware is not known. Build the
  device image with `fsck` in its initramfs. Whether `fsck` repairs such a
  journal in every case was not shown; the unit's `RequiresMountsFor=` keeps
  the server stopped while the data volume is not mounted.

### Finding a damaged file

Storage that lies about writes, or simply wears out, can damage pages of the
SQLite file without anyone noticing until a request reads them. Two checks
look for that damage before a request runs into it:

- **The server checks itself**, weekly by default
  (`storage.database.integrity_check_interval`; `0` turns it off). The first
  check runs one hour after start, never during start-up. It reads the file
  once first, unless the file is larger than the free memory (the log says
  which). Then it runs `PRAGMA integrity_check(<table>)` one table at a time,
  each in its own short read on a separate read-only connection, with a pause
  between tables. This compares every index with its table. If the WAL grows
  by more than 64 MB while one table is being read, the check gives up and
  logs it; that is why the server does not run one whole-file check, which
  inside a busy server once grew the WAL to 918 MB. A finding is logged, sets
  `keyorix_sqlite_integrity_check_last_result{outcome="damaged"}` and fires
  `KeyorixSQLiteIntegrityCheckFailed`. **The server keeps running, and
  secrets in undamaged pages are still served.** The damage can spread with
  further writes, so treat the alert as urgent.
- **`keyorix-server admin validate`** runs the whole-file `PRAGMA
  integrity_check`. On top of what the server's check covers, it finds pages
  that belong to nothing (in no table and not on the freelist).
  `--integrity-only` runs just this check, next to a running server.

What neither does: `integrity_check` finds structural damage (broken page
links, cells outside their page, indexes that disagree with their table), not
every changed byte. A flipped bit inside a stored value that leaves the page
structure intact is not found here. For secrets, decryption then fails, which
is what a request sees.

How long a check takes depends mostly on whether the file is in memory.
Measured figures:

| Database | Medium | Step | Time |
|---|---|---|---|
| 114 MB | spinning disk, cold | whole-file `integrity_check`, no pre-read | 52–62 s |
| 114 MB | spinning disk | pre-read, then `integrity_check` | 2.4 s + 1.0–1.2 s |
| 966 MB | SSD | pre-read, then `integrity_check` | 2.1 s + 14–15 s |
| 966 MB | SSD | `quick_check` instead | 2.1–2.3 s |
| not recorded | 7200 rpm disk, cold | whole-file `integrity_check` | 951 s |
| 1.1 GB | virtual disk (about 55 MB/s), cold | table by table after a pre-read (the server does not pre-read, see below) | 20.6 s + 5.5 s (`audit_events` 5.3 s) |
| 1.1 GB | same, cold | the server's check: table by table, no pre-read | 2 min 28 s (`audit_events` 2 min 26 s) |
| 1.1 GB | same, cold, 128 MB memory limit (pre-read skipped) | table by table | 4 min 41 s (`audit_events` 4 min 31 s) |
| 1.1 GB | same, after the pre-read | whole-file `quick_check` / `integrity_check` | 2.0 s / 5.5 s |

The running server does not pre-read its database file: reading and closing the
file from a second handle inside the server process drops the process's own
SQLite file locks on it. Only `admin validate`, whose process has no other
connection to the file, pre-reads.

The checker's own peak memory was 23–82 MB in those runs. In the 1.1 GB runs
the process peaked at about 51 MB resident with and without the 128 MB limit
(no out-of-memory kill, no swap): memory does not grow with the database,
only the time does. The server
deliberately runs `integrity_check` rather than the cheaper `quick_check`:
`quick_check` does not compare indexes with their tables.

If a check fails: stop writing (stop the server), keep a copy of the file
with its `-wal` and `-shm`, and restore from a backup
([§6](#6-backup-and-restore)). Do not run VACUUM or REINDEX first: they
rewrite the file and can destroy what the copy would have kept.

## 5. Sizing guidance

Qualitative only; measure on your hardware.

- **One process, one device.** Secret reads are bounded by the per-commit disk
  sync at `strict`, not by memory or page cache, so a faster, power-loss-safe
  disk helps more than extra RAM
  ([PERFORMANCE.md](PERFORMANCE.md#sqlite-settings)). A 64-bit Pi-class board
  with a good disk is a reasonable fit for a site's own secrets and a modest
  number of local clients; it is not a hub for a large fleet.
- **Footprint is guarded, not promised.** `scripts/edge/footprint.sh` measures
  the release binary (full and air-gapped builds) and the peak memory of a
  started, idle server against a budget kept in the repository, so growth is a
  visible decision rather than an accident. It is the idle floor: a loaded
  server needs more ([runtime-tuning.md](runtime-tuning.md)), and what your
  hardware needs is yours to measure.
- **Disable swap** ([hardening guide §7](security/hardening-guide.md#7-process-and-host-hardening)).
  On a small-RAM board this means leaving headroom rather than relying on
  swap, so keep co-located services to a minimum.
- **Disk growth is dominated by the audit trail**, not by secrets. Size the
  data volume from the audit retention you must keep (`GET
  /api/v1/audit/retention` reports coverage), and plan an off-box export
  rather than letting the device hold history forever.
- **One server, one writer.** SQLite is not for running several Keyorix
  replicas. If an edge site needs more than one node or high availability, use
  PostgreSQL and treat it as a small data-centre deployment.
- **Time.** The audit trail and checkpoint schedule use the device clock.
  Give an unattended device a reliable clock source (a local NTP server, or an
  RTC with a battery) so that a long power-off does not leave timestamps wrong.
  What a wrong or corrected clock does, and what to do about it, is in
  [§5a](#5a-no-ntp-what-a-bad-clock-does).

### 5a. No NTP: what a bad clock does

A device with no battery-backed clock and no time source boots at the epoch or
at the time it was last switched off. Keyorix keeps working, but several
decisions depend on the clock, and the server protects itself against a clock
that goes backwards in ways an operator has to know about. The cases below are
exercised with injected clocks (`internal/core/edge_clock_skew_test.go`,
`internal/clockcheck`, `server/clock_warnings_test.go`); the long-running
session, token and lease properties are fuzzed (`FuzzClockJumpNeverAuthorizesExpired`).

**The rule: set the clock before the service starts, and restart the service
if you ever step it backwards.** Order the service after `time-sync.target`
(it only waits when a time-sync service is enabled); on a site with no time
source, set the clock once at commissioning and put an RTC battery in the
device.

| What happens to the clock | Effect | What to do |
|---|---|---|
| Wrong at start-up (before the build date of the binary, for example the epoch) | The server starts and logs a warning on every start. TOTP codes fail (the authenticator and the device must agree to within one 30 s step). A TLS certificate minted by this clock would be useless, so `admin init` refuses to generate one and says why. | Set the clock, then restart. |
| Stepped **forward** | Sessions, tokens and leases that expire inside the jump expire at once; secrets with an expiry date in the jump are expired; the server logs the step. | Users log in again. Nothing is lost. |
| Stepped **backward** by 30 s or less | Nothing; this is the tolerance for ordinary NTP corrections. | None. |
| Stepped **backward** by more than 30 s | By design the server will not trust a clock that went back. Until the clock passes the latest time the process had seen, or the service restarts: **every secret value read is refused** (it answers as "expired", even for secrets that never expire) and **every second-factor login is refused** (recovery codes too). The server logs a warning when it sees the step. A TOTP code for the corrected time is also refused until the corrected clock passes the highest time-step already accepted; after a restart, log in with a recovery code, or wait. | **Restart the service** right after correcting a clock that had run ahead. |
| Clock stepped back **before** the server ever saw a credential's expiry | The credential is judged on the device's clock and lives as long as the step back. This is inherent to absolute expiry times ([ADR-094](adr-094-time-handling.md)). | Keep the clock from running backwards; revoke credentials you do not trust. |

Other things the clock touches:

- **Audit entries.** Each entry carries the device clock's time, but the chain
  is ordered by its hashes, not by time: a trail whose timestamps jump around
  (clock set, epoch boot, correction) still verifies, and a rewritten timestamp
  still breaks it. Treat timestamps as unreliable across any clock correction.
  The checkpoint anchor you keep off the device is the only independent record
  of when an entry existed.
- **TLS certificates.** The self-signed certificate from `admin init` lasts a
  little over a year and is not renewed by the server. On every start the server
  warns when the certificate is expired, not valid yet on this clock (a clock
  that is behind), or within 30 days of expiry. A certificate issued while the
  clock was wrong has to be replaced, not waited out.
- **Scheduled jobs.** Periodic jobs tick on the process's monotonic clock, so a
  clock step does not make them run early or late; what they decide to do (what
  is due, what has expired) uses the wall clock.
- **Licence.** Evaluated locally against the device clock, offline, and degrades
  rather than denies ([ADR-094](adr-094-time-handling.md)).

### 5b. Footprint and architectures

Four scripts guard what a small ARM board depends on. They are regression guards:
each fails when something grows or stops being static, and none of them is a
performance claim. Budgets are ceilings with headroom, kept in the repository,
and raised in the PR that causes growth.

| Script | What it checks | Runs the server? |
|---|---|---|
| `scripts/cgo-dependency-guard.sh` | No shipped binary can pick up cgo: every non-stdlib dependency is scanned for `import "C"` per OS, release build commands set `CGO_ENABLED=0`, and `--binaries DIR` checks built binaries with `go version -m`. | No |
| `scripts/edge/crossbuild-check.sh` | The same cgo scan and static check for the server and the CLI on exactly the edge targets, `linux/arm64` and `linux/arm` (armv7). It catches cgo files that only apply to one architecture. `--self-test` shows it fails on a package that imports `"C"`. | No (cross-compile only) |
| `scripts/edge/footprint.sh` | Stripped server size per platform and build profile (full and air-gapped), and peak memory of an idle SQLite server on the host, against `scripts/edge/footprint-budget.tsv`. | Host only |
| `scripts/ci/footprint-check.sh` | Stripped server and CLI size and idle peak memory of a secure-baseline SQLite server against `scripts/ci/footprint-budget.json`; `--self-test` shows it fails on a tiny budget. | Host only |

Run them from the repository root:

```sh
scripts/edge/crossbuild-check.sh              # or --self-test
scripts/edge/footprint.sh --targets linux/arm64,linux/arm
scripts/ci/footprint-check.sh --self-test
```

Memory is measured only for the platform the script runs on, so a budget for a
platform with no memory row is skipped with a message, never passed. Nothing in
this repository has run the server on a Raspberry Pi: the ARM targets are
proven to compile and link, and the commissioning checklist
([§10](#10-commissioning-checklist)) on your own device is what proves they run.

## 6. Backup and restore

A complete backup is the database **and** the key-material files, bundled in
one archive by `keyorix-server admin backup`; neither alone is useful
([AIRGAP_RUNBOOK.md](AIRGAP_RUNBOOK.md), [SELF_HOSTING.md §5](SELF_HOSTING.md)).

```sh
# SQLite: stop the server first, a backup beside a live SQLite server is refused.
keyorix-server admin backup --output /media/usb/keyorix-backup-$(date +%F).tar.gz
keyorix-server admin audit export-checkpoint --output /media/usb2/checkpoint-$(date +%F).json
```

- **Move the archive off the device.** A backup that stays in the cabinet is
  lost with the cabinet. Removable media carried off-site is a normal answer
  at air-gapped sites.
- **Hold the checkpoint anchor separately** from the archive, ideally on
  write-once media. The archive's signed manifest catches a tampered archive, not a rewritten history;
  an externally-held anchor is what constrains someone with the whole device.
- **Record the master passphrase separately** from both (or, for a TPM- or
  Shamir-based KEK, the custody described in [§9](#9-recommended-hardening)).
- **Restore into a fresh, empty data directory with the same config.**
  `admin restore --input <archive>` verifies the manifest signature, refuses a
  key-file set that does not match your encryption settings, writes
  atomically, applies pending migrations and runs `admin verify-audit`
  automatically, failing if the chain is broken. `--overwrite-existing` moves
  the old file aside instead of truncating it.
- **Restoring an old backup onto the same device is refused** when the device
  has already progressed past it, because it would undo revocations. A
  replacement device has no witness file and no such check, so restore only
  an archive you trust to be the latest.
- **A TPM-sealed KEK is bound to that TPM.** The sealed blob cannot be
  unsealed on a replacement unit. Plan the replacement path before you need it
  (see [CONFIGURATION.md](CONFIGURATION.md), `tpm` provider).
- **Drill the restore** on a spare device before relying on it.

## 7. Air-gapped updates

There is no network pull. Updates travel as signed update bundles
([air-gap-updates-design.md](air-gap-updates-design.md), ADR-064):

1. On a connected machine, obtain the release bundle and check the release
   artifacts against what you expect.
2. Carry it to the site on removable media.
3. On the site, `keyorix bundle verify <file>` checks the signature against the
   public key compiled into that `keyorix` binary, offline and fail-closed. Do not
   skip it; it is the offline equivalent of an image-digest check
   ([hardening guide §10](security/hardening-guide.md#10-supply-chain-and-updates)).
   The published v0.97.0 binaries compile in no key (issue
   [#4889](https://github.com/keyorixhq/keyorix/issues/4889)), so with them every
   bundle is refused; you need a `keyorix` built with your trusted key, and the
   hardening guide says how
   ([airgap-proof.md](operations/airgap-proof.md) has the measurement).
   `bundle import` re-verifies and is a licensed capability; see the design
   document for the exact gating.
   Caveat (2026-12-02): v0.97.0 and earlier embed no verification key, so `bundle verify`
   and `license install` do not work on those release binaries; see
   [the caveat](security/embedded-keys-caveat.md).
   <!-- EMBEDDED-KEY-CAVEAT -->
4. **Take a backup and an audit anchor first** (§6), read
   [UPGRADING.md](UPGRADING.md) for the version you are moving to, then replace
   the binary. Pending migrations are applied by the server.
5. Pin a release, never `latest`, so every unit on a site runs a known version
   and rollback is a known step.

Updating an unattended device over a flaky power supply is when to use a UPS or
a maintenance window; an interrupted binary swap is the part this page cannot
make atomic for you, so keep the previous binary until the new one has started
and `admin validate` is clean.

## 7a. Unattended operation: start at boot, recover without anyone

**Start at boot.** Ready-to-adapt service definitions are in
[`deploy/edge/`](../deploy/edge/): `keyorix-server.service` (systemd) and
`io.keyorix.server.plist` (launchd, a LaunchDaemon so it runs with nobody
logged in). Both restart the server after any exit and run it as an
unprivileged user from the data directory, where `keyorix.yaml`, the database
and the key files live together. The systemd unit hands the master passphrase
over as a credential file (`LoadCredential=` +
`--passphrase-file=${CREDENTIALS_DIRECTORY}/…`), so it is neither in the
environment nor on the command line
([ADR-099](adr-099-master-passphrase-sourcing.md)), waits for the data volume
to be mounted, and never gives up retrying a start that can succeed (it stops
on an exit that only an operator can fix; see "Start after a reboot"). `deploy/edge/edge_units_test.go`
runs the unit's real `ExecStart` line against the built server, kills it and
runs it again, and pins the directives above.

The systemd unit was booted for real on Debian 13 (systemd 257) in a virtual
machine on 2027-01-02. That boot showed what a test run as an ordinary user
could not: systemd hands a service with `User=` its credential as a root-owned
file of mode 0440, group root, which the service user reads through an ACL
entry (the group bits `stat` shows are the ACL mask). The server refused it as
group-readable and exited 78. It now accepts exactly that shape for
`--passphrase-file`, the `*_FILE` variables (`KEYORIX_MASTER_PASSWORD_FILE`),
a file KEK and Shamir share files: owned by root, no group write or execute
bit, nothing for others, directly inside `$CREDENTIALS_DIRECTORY`, which must
itself be owned by root and writable by nobody else, all judged on the opened
file (`IsSystemdCredential`, `internal/secretenv`). Any other group- or
world-readable file is still refused. With that change the shipped unit (paths
and user renamed, nothing else) was booted again on the same kind of host,
Debian 13 with systemd 257: healthy about 3 s after `systemctl start`, and
healthy again about 31 s after a `kill -9` of the server (`RestartSec=30`). The
credential there was `-r--r-----+ root root` in a `dr-xr-x---+ root root`
directory. The launchd plist has not been booted.

**Recovering from stuck states.** Each of these is exercised against the real
binary (`server/edge_unattended_integration_test.go`, `scripts/edge/crash-soak.sh`):

| State after an unclean stop | What happens | Operator action |
|---|---|---|
| Stale lock files (`*.lock` beside the database and in the key directory) | Every lock is a kernel `flock`, released when the process dies; only the empty file stays, and its content is never read. | None. Do not delete them by hand while the server runs. |
| Interrupted first-time or upgrade migration (power cut mid-start) | The schema is built idempotently; the next start finishes it. | None. Do not restore an older database to "fix" it. |
| Data volume full | Writes fail with an error response (HTTP 500) and are not acknowledged; nothing acknowledged earlier is lost and the database is not damaged. A secret value is still returned only while its audit row commits (a small audit write can fit in space a failed write left behind); once that write fails too, the read is refused (HTTP 500). | Free space, then restart the service. A real full filesystem has not been run yet (pending the e2e VM): the tests simulate failing writes. |
| Crash or `kill -9` at any point | See [§4](#4-power-loss-what-to-expect). | None; run `admin verify-audit` if you care. |

**What an operator must still do.** Monitor free space on the data volume and
alert before it is full: a full disk stops writes, and with them reads that
must be audited. Ship `admin verify-audit --json` and the checkpoint anchor off
the device. Keep the master passphrase credential, the config and the
recovery key backed up separately ([§6](#6-backup-and-restore)). A unit file
only restarts the process: it cannot tell a healthy server from one that is up
and refusing every request, so watch `/health` from outside.

The five subsections below say what the code does today and what you must do.
Where the code does not do something, it is written as a limit, not as a
promise. File names are given so a reviewer can check each claim; look the
function up by name, line numbers drift.

### Start after a reboot: there is no unseal step

The server has no sealed state and no unseal call. At every start it gets its
key-encryption key (KEK) itself, then serves; if it cannot, the start fails
(`initializeEncryption` in `server/boot_encryption.go`, called from
`server/boot_core.go`). What it needs depends on
`storage.encryption.key_provider.type`:

| Provider | What the server does at start | Unattended? |
|---|---|---|
| `password` (default) | Reads the passphrase from `--passphrase-fd`, `--passphrase-file`, `--passphrase-stdin`, or `KEYORIX_MASTER_PASSWORD` / `KEYORIX_MASTER_PASSWORD_FILE`, in that order (`ResolvePassphrase`, `internal/crypto/passphrase.go`). It never prompts. | Only if the passphrase is stored on the device (the systemd credential file above). Then host access means key access ([§8](#8-securing-physical-access)). |
| `file`, `env`, `exec` | Reads the KEK from a file, a variable, or the output of a command. | Yes, with the same consequence: whatever holds the KEK is on the device. |
| `tpm` | Unseals the KEK inside the device's TPM (`internal/crypto/tpm_provider.go`). | Yes, on that TPM only; the blob cannot be unsealed anywhere else ([§6](#6-backup-and-restore)). |
| `shamir` | Needs K shares from share files or variables at start (`internal/crypto/shamir_provider.go`). | Only if K shares stay on the device, which removes the point of splitting. Limit: there is no way to supply shares to a running, waiting server. |
| `aws-kms`, `gcp-kms` | Calls the cloud KMS to decrypt the wrapped KEK, under a timeout (`KMSKeyProvider.KEK`, `internal/crypto/kms_provider.go`). | Only while the KMS is reachable. Limit: the server cannot start with the link down. |

**A start that fails says what kind of failure it was.** The server exits with a
status the service manager can act on, and prints one hint line last on stderr
(plain text, even with `server.log.format: json`; it repeats no secret and no
path, the line above it is the error as before). The numbers are constants in
`server/boot_exit.go`; `deploy/edge/edge_exit_codes_test.go` fails if the shipped
unit names different ones.

| Exit status | Class | Examples | Shipped systemd unit |
|---|---|---|---|
| exit 78 | An operator must fix it; waiting cannot help. | Config file unreadable or invalid; key file missing, unreadable or inconsistent; master passphrase file missing, empty or wrong; transport or file-permission refusal; database login refused (an authentication error from Postgres); an undeclared transaction-mode pooler; a KMS that refused (access denied, key not found or disabled; for `aws-kms` and `azure-kms`, a TLS certificate the host does not trust: `gcp-kms` reports that as gRPC `UNAVAILABLE`, which is 75); an `exec` key helper that exited with an error. | `RestartPreventExitStatus=78`: not restarted. `systemctl status` shows the unit failed with `status=78`; fix the cause, then `systemctl restart keyorix-server`. |
| exit 75 | A dependency that may come back. | The cloud KMS (`aws-kms`, `gcp-kms`, `azure-kms`, including the Entra ID token endpoint `azure-kms` signs in to first) or a remote database cannot be reached: connection refused, DNS failure, timeout. A KMS or Entra ID that answered "not now": HTTP 5xx or 429, an AWS throttling error, gRPC `UNAVAILABLE`, `INTERNAL`, `DEADLINE_EXCEEDED` or `RESOURCE_EXHAUSTED`. An `exec` key helper that did not finish within its 30 s timeout. A key-provider fallback chain (`key_provider.fallbacks`) in which at least one member could not be reached. | Restarted after `RestartSec=30` (`Restart=always`, `StartLimitIntervalSec=0`), for as long as it takes. |
| exit 1 | Everything else, as before. | A crash, a listener port in use, a lock held by another server, a database that answered with a non-login error (starting up, too many connections), a connection closed during the Postgres login. | Restarted after `RestartSec=30`. |

What the code does not do, written as limits:

- The class comes from the failing step, not from a guess about the cause. A
  network error while reaching the KMS or database, or a KMS answering with a
  server-side or throttling error, is 75; a KMS that answered and refused
  (wrong key, access denied) is 78 for the key provider. For `azure-kms`,
  Entra ID refusing the sign-in (a wrong client secret or application) is 78;
  a sign-in that got no answer is 75. A fallback chain is 78 only when every
  member refused: a member that could not be reached may come back and serve
  the KEK, so the chain is 75. A connection Postgres
  (or a proxy in front of it) closed during the login is 1, not 78: a backend
  that is down or restarting looks the same as refused credentials. A failure
  no step classified stays 1 and is retried.
- `RestartSec=30` is one delay for every restart, crashes included: after a
  crash or an OOM kill the server is back after 30 s, not 5. systemd's growing
  delay (`RestartSteps=`, `RestartMaxDelaySec=`) needs v254 and this guide
  names no minimum systemd version, so the unit uses the fixed delay. The
  launchd plist is unchanged (`KeepAlive`); it does not act on the status.
- The server does not wait for a passphrase, does not come up in a reduced
  mode, and sends no alert. After exit 78 nothing runs: the watch on `/health`
  from outside, or an alert on a failed unit, is how you find out.
- Run natively against the built binary: missing passphrase file, missing key
  file, unparseable config, an `aws-kms` answering access denied (all 78), an
  unreachable `aws-kms` endpoint, an `aws-kms` answering 500 or throttling, and
  a Postgres nothing listens for (all 75), in
  `server/boot_exit_codes_integration_test.go`, and a malformed Postgres DSN
  (78). The Azure and GCP answers and the fallback chain are covered by unit
  cases only; the Azure sign-in cases drive real `azidentity` credentials
  against an Entra ID stub and a closed port (`server/boot_exit_chain_test.go`).
  One case is still 78 although it may come back: a `gcp-kms` whose OAuth token
  endpoint cannot be reached while the KMS endpoint can (gRPC reports it as
  `UNAUTHENTICATED` with the cause only as text). With the uplink down the
  KMS endpoint fails first and that is 75. Not run: a real systemd
  honouring `RestartPreventExitStatus=` and `RestartSec=`, a container start,
  and a real cloud KMS outage (pending e2e VM).

### Stuck states: WAL left behind after `kill -9`

The database runs in SQLite WAL mode (`_journal_mode=WAL` in `sqliteDSN`,
`internal/storage/factory_local.go`). After `kill -9` or a power cut the
`-wal` and `-shm` files stay beside the database. Keyorix has no repair step
of its own: SQLite replays the log when the database is next opened, and the
server then tightens the sidecars' mode to `0600`
(`tightenExistingLocalStorageFiles`, same file). The lock files are covered in
the table above.

- **Do nothing and start the service.** The crash soak in [§4](#4-power-loss-what-to-expect)
  exercises exactly this.
- **Never delete or move the `-wal` file of a database that was not closed
  cleanly.** Committed transactions can exist only in the log; removing it
  loses them. Copying the database file alone is not a backup; use
  `admin backup` ([§6](#6-backup-and-restore)).
- Limit: this is a process-kill result. A power-cut run on a device that drops
  unsynced writes has not been done ([§4](#4-power-loss-what-to-expect)).

### Self-update and rollback

Keyorix does not update itself. There is no network pull and nothing in the
server swaps a binary in or out ([§7](#7-air-gapped-updates)); you replace
the binary, or a unit file restarts the same one. What the server does do, at
every start, is compare its schema epoch with the database's
(`checkSchemaEpochFor`, `internal/storage/factory_schema_epoch.go`, called from
`internal/storage/factory.go`): it applies pending migrations to an older
database and refuses to start on one that is newer than itself or whose
recorded compatibility floor is above its own epoch.

- **Before an update:** take a backup and an audit anchor ([§6](#6-backup-and-restore)).
- **After a bad update:** whether putting the old binary back works depends on
  whether the new release raised the compatibility floor. If it did, rollback
  is a restore of the backup. The decision, the commands and the refusal
  messages are in [UPGRADING.md §7](UPGRADING.md#7-rollback) and
  [operator/upgrade-rollback.md](operator/upgrade-rollback.md); they are not
  repeated here.
- Limits: there is no health-gated swap, no two-slot layout and no automatic
  rollback. An unattended device that updates itself is something you build
  around the server, and the restart loop above will keep restarting a binary
  that refuses a newer database.

### No NTP: where the clock matters in the code

What a bad clock does, and what to do, is in [§5a](#5a-no-ntp-what-a-bad-clock-does).
Where each part lives:

- **TOTP.** A code is accepted for the current 30 s step and the one before
  and after it (`validateTOTPStep`, `internal/core/mfa.go`); a step already
  used is refused (`LastUsedStep`, `internal/storage/models/models.go`). A
  clock more than about a minute off from the authenticator fails TOTP logins.
- **Token, session, share and connect expiry.** Judged on the device clock,
  clamped to an in-memory high-water mark so a small step back does not extend
  anything (`authEffectiveNow` in `internal/core/auth.go`,
  `shareEffectiveNow` in `internal/core/permissions.go`,
  `connectEffectiveNow` in `internal/core/connect.go`). Limit: the mark lives
  in process memory. A restart forgets it, so a clock that is still wrong
  after a restart is trusted as it reads.
- **Dynamic-secret leases** refuse a clock more than 30 s behind the mark
  (`leaseClockRegressionTolerance`, `internal/core/dynamic_secrets.go`).
- **Start-up checks.** A clock earlier than the binary's build date logs a
  warning and the server still starts (`internal/clockcheck`, called from
  `server/clock_warnings.go`); certificate validity is checked in the same
  place. `admin init` refuses to mint a certificate on such a clock
  (`server/admin/init_secure.go`).
- **Audit timestamps** come from the same clock and do not order the chain
  (§5a). Limit: the server cannot tell you which timestamps were written while
  the clock was wrong.

### Offline operation

- **Licence:** evaluated locally against the device clock, with no call out;
  the result is written to the audit record at start (`AuditLicenseState`,
  `server/main.go`; [ADR-065](adr-065-offline-license-validation.md)).
- **Updates:** signed bundles on removable media only ([§7](#7-air-gapped-updates)).
- **What still needs a network:** anything you configure that points off the
  device: a cloud KMS KEK provider (above), an identity provider for SSO, a
  remote PostgreSQL, or a rotation or dynamic-secret target. The server reaches
  them when it uses them; this guide has not tested each with the link down.
  Limit: there is no offline substitute for a cloud KMS KEK, so a device that
  must boot with no link needs a local KEK provider.
- **What you must do:** at commissioning, start the service with the network
  cable out and confirm it reaches `/health` and serves a secret read
  ([§10](#10-commissioning-checklist)).

## 8. Securing physical access

Whoever holds the device and its disk is the strongest adversary in the
[threat model](security/threat-model.md); a cabinet lock is part of the
security design, not an extra.

- **Host access equals data access for a file- or password-derived KEK.** With
  that provider, host root already has the material to decrypt the database
  ([hardening guide §2](security/hardening-guide.md#2-encryption-key-management)).
  A KEK that is not stored on the data disk is what makes a stolen disk
  insufficient.
- **TPM provider (`storage.encryption.key_provider.type: tpm`)** seals the KEK to the
  device's TPM 2.0; only the sealed blob is on disk, so a disk pulled from the
  device cannot be decrypted alone, and no passphrase is needed at boot. Two
  limits to state to anyone relying on it: the seal is to that TPM chip, not
  to a measured boot state (no PCR policy yet), so it does not defend against
  a tampered boot chain on the genuine device; and clearing or replacing the
  TPM makes the blob unrecoverable ([CONFIGURATION.md](CONFIGURATION.md)).
- **Password provider** needs `KEYORIX_MASTER_PASSWORD` at every start. On an
  unattended site that means the passphrase is stored somewhere on the device
  or supplied by something else; weigh that honestly. If it sits on the same
  disk, a stolen device gives up everything.
- **Shamir split custody** (`type: shamir`) fits sites where no single person
  or device should hold the key. Always set `shamir_commitment`; losing more
  than N-K shares destroys the data.
- **Keep the recovery key off the device** (`admin recover-admin` needs host
  access *and* a separately-held key). Never enable keyless admin recovery on
  an unattended device; see [§9](#9-recommended-hardening).
- **Seal the physical interfaces.** Disable or lock unused USB ports, serial
  consoles and debug headers, set a boot-loader password and disable booting
  from external media, and use full-disk encryption on the data volume as a
  second layer. These are host controls Keyorix cannot enforce; see
  [hardening guide §11](security/hardening-guide.md#11-what-this-guide-does-not-cover).
- **Shell access to the device is database access.** The `keyorix` CLI is
  REST-only, but `keyorix-server admin ...` runs on the device with the
  database and key files. Keep shell access for the people you would trust with
  the raw database.
- **Core dumps are suppressed unconditionally** (`RLIMIT_CORE=0`). Do not
  override it in a service unit.

## 9. Recommended hardening

Start from the [hardening guide](security/hardening-guide.md); the edge-specific
summary is:

```yaml
security:
  require_transport_tls: true       # refuse to serve cleartext
  require_mfa: true                 # or scope to sensitive projects
  insecure_allow_unsafe_file_permissions: false
  login_lockout:
    insecure_disable_login_lockout: false     # keep the lockout on

server:
  http:
    ratelimit:
      enabled: true

storage:
  type: local
  database:
    path: /var/lib/keyorix/keyorix.db
    require_existing_path: true
    # audit_durability: strict        # the only level on SQLite; set it on PostgreSQL
  encryption:
    key_provider:
      type: tpm                       # or shamir / a KMS where the site has one

audit_checkpoints:
  insecure_disable_audit_checkpoints: false   # keep checkpoint signing on
```

- Terminate TLS on the device (`server.http.tls`) or in a trusted local proxy;
  a local-only deployment still carries bearer tokens and secret values.
- Run the server as an unprivileged user, keep the data and key directories
  readable only by it, and keep the host patched through the same
  removable-media path as Keyorix itself.
- Keep checkpoint signing on, and run `keyorix-server admin verify-audit` on a
  schedule, appending `--json` to a log that leaves the device. If the site
  has a collector, forward audit with `audit.siem` and use its `spool_dir` so a
  link outage does not drop the off-box copy
  ([hardening guide §5](security/hardening-guide.md#5-audit-and-monitoring)).
- Scope every automation token to the narrowest permissions and the single
  project it serves; a leaked unscoped token has its owner's full reach.

### `insecure_` settings that must stay off

Every `insecure_*` key opts out of a safety check. On an edge device none of
them is needed to make an install work; if one seems to be, fix the cause
(a certificate, a path, a permission) instead. Leave all of these at their
default of `false`:

| Key | What turning it on gives up |
|---|---|
| `storage.database.insecure_audit_skip_reads` | Successful secret reads stop being audited. No record of who read what. |
| `storage.database.insecure_audit_skip_durable_sync` | Deprecated alias of `audit_durability: standard`. Not valid on SQLite; do not use it on PostgreSQL edge installs either. Use `audit_durability: strict`. |
| `audit_checkpoints.insecure_disable_audit_checkpoints` | Signed checkpoints, which make tail-truncation and re-seeding of the audit chain detectable. |
| `security.recover_admin.insecure_keyless_admin_recovery` | Admin recovery with host access alone. On an unattended device, physical access becomes admin access. |
| `security.login_lockout.insecure_disable_login_lockout` | Per-account brute-force lockout. |
| `security.insecure_allow_unsafe_file_permissions` | The refusal to use key or data files with permissive modes. |
| `storage.encryption.key_provider.insecure_allow_weaker_kek_fallback` | Lets a TPM/KMS outage silently downgrade to a weaker KEK source. Unattended hardware fails, so this is the setting most likely to be tempting. |
| `storage.encryption.key_provider.insecure_allow_kms_context_fallback` | Weakens the KMS install-binding check. |
| every `insecure_skip_verify` (`audit.siem`, `notifications.webhook`, `evidence_delivery.webhook`) | Server certificate verification. |
| `insecure_allow_plaintext_*_transport` and `insecure_allow_private_network_*` under `audit.siem`, `dynamic_secrets`, `evidence_delivery.webhook` and `notifications.webhook` | Cleartext transport to, and private-network targets for, outbound integrations. A private-network target is only appropriate if the collector is genuinely on one; each opt-out is logged and they are independent. |
| `sso.providers.insecure_trust_saml_asserted_email`, `sso.providers.saml.insecure_allow_idp_initiated_saml` | SAML identity checks. Only relevant if the site uses SAML. |

`admin validate --posture` reports every deviation from this list; run it
after any config change and as part of commissioning.

## 10. Commissioning checklist

1. Arm64 or amd64 build verified against its release checksums; airgap
   profile if no cloud integrations.
2. Data volume on storage that honours fsync; swap disabled; clock source set.
3. TLS on; MFA on; no `insecure_` key set (`admin validate --posture` clean
   apart from informational lines).
4. KEK provider chosen with its custody and replacement path written down.
5. First backup and checkpoint anchor taken and carried off-site; restore
   drilled on a spare.
6. Update path rehearsed with `bundle verify`.
7. Physical interfaces locked, boot media restricted, cabinet access logged.
