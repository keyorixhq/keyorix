## Licence: a clock set back behind the recorded time degrades the licence

- The server now records the latest time it has seen in `system_metadata`
  (`license_clock_high_water`), at start, 10 seconds later, every minute and on a graceful stop, on every replica (the
  `license_clock` background job). The recorded time also advances by the time the server
  has actually run, so holding a set-back clock does not stop it. No new table and no
  configuration key.
- A host clock more than 24 hours behind that recorded time makes the licence `invalid`:
  commercial features are off until the clock is corrected. The server still starts, and
  secrets access and features that need no licence are not affected. The startup line
  `License: ...` gives the reason with both times.
- The first start after the upgrade records the current clock. Nothing changes for a
  deployment whose clock is right. Replicas within 24 hours of each other do not affect
  each other.
- A forward clock step of more than an hour is recorded only after it held: for an hour
  when seen at start (a fast boot clock, or a downtime longer than an hour), for 24 hours
  when the clock jumped while the server was running. If a wrong future time was recorded anyway,
  correct the clock, stop every replica and run
  `keyorix-server admin license-clock-reset` (offline, audited). See
  [operator/licence-clock.md](../operator/licence-clock.md).
- `keyorix license status`, `license install` and `bundle import` read no server state and
  still judge a licence by the host clock alone.
