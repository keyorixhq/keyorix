# Licence clock: the recorded high-water mark and recovery

The offline licence (ADR-065) is checked against the host clock. Before #5820, setting the
clock back to any time after the licence's `issued_at` made an expired licence grant again.
The server now records the latest time it has seen and does not trust a clock that is clearly
behind it.

What this changes, and what it never touches:

- It changes only what a licence grants. When the clock is untrusted, the licence state is
  `invalid` and the server runs the community baseline, exactly as for a clock before
  `issued_at`. The server still starts, secrets can still be read and written, and features
  that need no licence are unaffected.
- The CLI (`keyorix license status`, `keyorix license install`, `keyorix bundle import`)
  reads no server state. It judges a licence by the host clock alone, as before. The
  server's startup line `License: ...` is authoritative.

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
  falls more than a day behind within a day and the licence degrades. Each replica adds only
  the time it has run since it last read the shared mark, so replicas never count the same
  time twice. Because the running time is written so often, restarting the server does not
  stop the mark either: a killed server loses at most the last minute of its running time,
  a stopped one nothing. Time while the server is down is never counted.
- The licence check uses the replica's in-memory copy and never reads the database.

## When the licence degrades

If the host clock is **more than 24 hours behind** the mark, the licence grants nothing.
The startup line and `GET /api/v1/license/status` give the reason:

```
License: community baseline (state invalid) reason="this host's clock (...) is more than a day behind the latest time this deployment has recorded (...): the clock is wrong or was set back; correct the clock — running the community baseline (...)"
```

The 24-hour tolerance is the same as the `issued_at` tolerance. Replicas whose clocks differ
by up to a day therefore never degrade each other. Fix: correct the host clock (NTP). The
licence grants again on the next check; no restart is needed.

## Forward clock jumps

A clock that runs far ahead (a bad NTP answer, a wrong BIOS date) would push the mark into
the future. The licence would then stay degraded after the clock is fixed. To prevent that,
a forward step the server cannot account for is **not recorded at once**:

- At start, a step of more than 1 hour past the mark: a host clock that is fast at boot
  (before NTP corrects it), or a server that was down for more than an hour.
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
of up to an hour is recorded at once, so a wrong clock can leave the mark at most an hour
ahead, well inside the 24-hour tolerance. The server logs each jump it is waiting on, and the moment it
accepts one (`License clock mark: ...`).

## Recovery: `keyorix-server admin license-clock-reset`

Use this only when a wrong future time was recorded (the jump held for more than a day) and
the licence stays degraded after the clock was corrected.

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

## Faults, restores and limits

- **Database fault.** A failed read keeps the last mark the replica knew, so a valid licence
  is not degraded by a transient error. If no mark was ever read (the database was
  unreachable at start), the licence is judged by the clock alone, as before #5820, until a
  read succeeds. A failed write keeps the new mark in memory. Every fault is logged and counted
  as a `license_clock` job failure.
- **Restore.** Restoring an older backup restores its older mark. A replica that is still
  running writes its higher in-memory mark back on its next record (the higher value
  wins). After an offline restore and a restart, the protection is weaker by the backup's age
  until the mark catches up: at once if the backup is less than an hour old, otherwise after
  an hour of running.
- **Restart loops.** A server killed (not stopped) within 10 seconds of every start never
  moves the mark, so a held set-back clock then never degrades the licence. Such a server
  serves almost nothing. Any slower loop moves the mark by its running time less at most a
  minute per restart. A server that never runs for an hour and is down for more than an hour
  between starts also loses each downtime: its mark then follows its summed running time,
  not the clock, so a clock set back by up to that lag is not detected. The first process
  that runs for an hour clears the whole lag.
- **Monotonic clock limits.** Time the host spends suspended is not counted, so the mark
  lags behind, which only weakens the protection and never degrades a valid licence. An
  operator who slows the kernel clock tick (`adjtimex`) also slows the monotonic clock, by up
  to about 10 %.
- **What it does not stop.** Anyone who can write the database can delete or lower the mark;
  after a restart that gives the behaviour before #5820. They can also raise it far ahead,
  which degrades commercial features only and is undone with `license-clock-reset`. Root on
  the host can change both the clock and the database. The mark makes rolling back the clock
  visible and ineffective for an operator without database write access. It is not a
  tamper-proof clock.
