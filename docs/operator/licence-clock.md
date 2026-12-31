# Licence clock: the recorded high-water mark and recovery

The offline licence (ADR-065) is checked against the host clock. Before #5820, setting the
clock back to any time after the licence's `issued_at` made an expired licence grant again.
The server now records the latest time it has seen and does not trust a clock that is clearly
behind it.

What this changes, and what it never touches:

- It changes only what a licence grants. When the clock is untrusted, the licence is judged
  at the recorded time less 24 hours instead of at the host clock (see "When the clock is
  behind the mark"): an expired licence stays expired, an in-date one keeps granting with a
  `WARNING`. The server always starts, secrets can still be read and written, and features
  that need no licence are unaffected.
- The CLI (`keyorix license status`, `keyorix license install`, `keyorix bundle import`)
  reads no server state. It judges a licence by the host clock alone, as before. The
  server's startup line `License: ...` is authoritative. To have the CLI use the server's
  grace period and deployment id, pass the server's config file with `--server-config`
  (all three commands): `license.grace_hours` and, when `--deployment-id` is not given,
  `license.deployment_id` are read from it. A named file that cannot be read is an error;
  `--grace-hours` together with `--server-config`, or a `--deployment-id` that differs from
  the file's, is refused.

## How the mark is kept

- The mark lives in the `system_metadata` table under the key `license_clock_high_water`, as
  an RFC 3339 UTC time. Every replica and every restart shares it.
- Each replica writes it at start, 10 seconds later, then once a minute, and once more on a
  graceful stop (the `license_clock` background job, with run times under
  `GET /api/v1/admin/scheduler-metrics`). The write is a compare-and-set that only moves the mark
  forward, so no replica, restart or set-back clock can lower it.
- The mark also moves forward by the time the server has actually been running (its
  monotonic clock), whatever the wall clock says. A clock that is set back and then held
  there, for example stepped back again from cron before it reaches the mark, therefore
  falls more than a day behind within a day, and an expired licence stays expired. Each replica adds only
  the time it has run since it last read the shared mark, so replicas never count the same
  time twice. Because the running time is written so often, restarting the server does not
  stop the mark either: a killed server loses at most the last minute of its running time,
  a stopped one nothing. Time while the server is down is never counted.
- The licence check uses the replica's in-memory copy and never reads the database.

## When the clock is behind the mark

*Changed 2026-12-26 (LICENSE-CLOCK-FIX-1, decision N1). Before, a clock more than 24 hours
behind the mark made every licence `invalid`, in date or not.*

If the host clock is **more than 24 hours behind** the mark, the licence is judged at
**the mark less 24 hours** instead of at the host clock. That time is always later than the
host clock, so it can only bring an expiry closer, never push it away:

- A licence that has expired (past its grace) at that time stays `expired`, however far the
  clock was set back. Setting the clock back never revives an expired licence.
- A licence still in date at that time keeps its state (`active`, or `expiring_soon` within
  30 days of expiry or in its grace window) and keeps granting.

In both cases the server logs, at start and whenever it changes:

```
WARNING: License clock mark: this host's clock (...) is ... behind the latest time this deployment has recorded (...): the clock is wrong or was set back; the licence is judged at ... until the clock is corrected (if the recorded time itself is wrong, see keyorix-server admin license-clock-reset)
```

and `GET /api/v1/license/status` carries the same warning in its `reason`. The 24-hour
tolerance is the same as the `issued_at` tolerance: a clock up to a day behind the mark is
judged at its own time with no warning, so replicas whose clocks differ by up to a day never
affect each other. Fix: correct the host clock (NTP). The licence is judged at the host clock
again on the next check, and the server logs that; no restart is needed.

## Forward clock jumps

A clock that runs far ahead (a bad NTP answer, a wrong BIOS date) would push the mark into
the future, and every replica whose clock is right would then judge the licence at that
future time (see above). To prevent that, a forward step the server cannot account for is
**not recorded at once**:

- At start, a step of more than 1 hour past the mark: a host clock that is fast at boot
  (before NTP corrects it), or a server that was down for more than an hour.
- The very first record of a deployment (no mark yet: a new install, or the first start
  after the upgrade that introduced the mark). Since LICENSE-CLOCK-FIX-1 (2026-12-26) it waits
  like a start step, so a host whose clock is wrong at its first boot does not record it.
- While running, the wall clock moving more than an hour faster than the process's
  monotonic clock between two observations.

Such a jump is recorded only after the clock has kept running steadily from it (within an
hour of drift): for **1 hour** when the step was seen at start, for **24 hours** when the
clock jumped while the server was running. If the clock is corrected within that time,
nothing is recorded and nothing needs recovering. A server that was down for more than an
hour behaves the same way: its mark keeps counting its running time and catches up with the
clock after an hour of running; its licence is unaffected in the meantime. The wait is not
kept across a restart, so a server that never runs for an hour while it is down for more than
an hour between starts loses each downtime from the mark (see "Restart loops" below). A step
of up to an hour is recorded at once.

These holds do not bound how far ahead the mark can get: a clock that is wrong and stays
wrong for the hold (an hour at start, a day while running) is recorded, however far ahead it
is. *Corrected 2026-12-26: this page used to say a wrong clock could leave the mark at most an
hour ahead, which was not true.* What a mark ahead costs: while the licence is in date at the
mark less a day, nothing but the `WARNING` above; a licence that would expire before that
time reads `expired` early. In that case correct the clock and run the recovery below. The
server logs each jump it is waiting on, the pending first record (`no time is recorded yet`),
and the moment it accepts one (`License clock mark: ...`).

## Recovery: `keyorix-server admin license-clock-reset`

Use this only when a wrong future time was recorded (a jump held through its wait) and, after
the clock was corrected, the server still logs the `WARNING` above or the licence reads
`expired` although it is in date at the host clock.

1. Correct the host clock first. The command trusts it.
2. Stop every server replica. A running replica keeps the old mark in memory and would write
   it back. The command takes the database's exclusive lock.
3. Preview: `keyorix-server admin license-clock-reset --config /etc/keyorix/keyorix.yaml --dry-run`
4. Reset: `keyorix-server admin license-clock-reset --config /etc/keyorix/keyorix.yaml`
5. Start the replicas.

The command needs no network. It is written to the audit chain (`admin.license_clock_reset`,
actor `admin_cli`) before the mark changes; if that write fails, nothing changes. It only
ever lowers the mark to the host clock: with no mark, or a mark that is not ahead of the
clock, it does nothing. If the mark changed while it ran (a replica was still running), it
refuses and changes nothing.

## Signing keys with a last valid day

A trusted key can carry a last valid day (`keyorix trust list` shows it). From LICENSE-TAILS-1
the key is judged at the later of the host clock and the same time floor as the licence, never
on the host clock alone:

- the server: the build date of the server binary, for the licence key;
- `keyorix bundle verify`: the build date of the CLI;
- `keyorix bundle import`: the later of the CLI build date and the release date of the last
  verified import in `--dest`, for the licence key and the update key.

A key that ran out before that date is refused however far the clock is set back, with
`... was trusted until the end of <day> UTC (judged at the time floor <time>: this host's clock
reads earlier, it may have been set back)`. A key still in date at the floor is never refused
because the clock reads earlier. Action: correct the host clock; if the key really ran out,
install a release that trusts its successor.

## Faults, restores and limits

- **Database fault.** A failed read keeps the last mark the replica knew, so a valid licence
  is not judged at a stale time by a transient error. If no mark was ever read (the database was
  unreachable at start), the licence is judged by the clock alone, as before #5820, until a
  read succeeds. A failed write keeps the new mark in memory. Every fault is logged and counted
  as a `license_clock` job failure.
- **Restore.** Restoring an older backup restores its older mark. A replica that is still
  running writes its higher in-memory mark back on its next record (the higher value
  wins). After an offline restore and a restart, the protection is weaker by the backup's age
  until the mark catches up: at once if the backup is less than an hour old, otherwise after
  an hour of running.
- **Restart loops.** A server killed (not stopped) within 10 seconds of every start never
  moves the mark, so a clock set back and held there keeps granting a licence that expired
  after the mark was last moved. Such a server
  serves almost nothing. Any slower loop moves the mark by its running time less at most a
  minute per restart. A server that never runs for an hour and is down for more than an hour
  between starts also loses each downtime: its mark then follows its summed running time,
  not the clock, so a clock set back by up to that lag is not detected. The first process
  that runs for an hour clears the whole lag.
- **Monotonic clock limits.** Time the host spends suspended is not counted, so the mark
  lags behind, which only weakens the protection and never costs a valid licence. An
  operator who slows the kernel clock tick (`adjtimex`) also slows the monotonic clock, by up
  to about 10 %.
- **What it does not stop.** Anyone who can write the database can delete or lower the mark;
  after a restart the licence is then judged at the later of the clock and the build date of
  the server binary (the time floor, LICENSE-HARDEN-1), which no database write can lower, so
  a licence that expired before the binary was built stays expired. They can also raise it far ahead,
  which can only make the licence read `expired` early (commercial features only) and is
  undone with `license-clock-reset`. Root on
  the host can change both the clock and the database. The mark makes rolling back the clock
  visible and ineffective for an operator without database write access. It is not a
  tamper-proof clock.
