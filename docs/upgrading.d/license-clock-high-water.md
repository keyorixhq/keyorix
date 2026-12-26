## Licence: a clock set back behind the recorded time cannot revive an expired licence

- The server now records the latest time it has seen in `system_metadata`
  (`license_clock_high_water`), at start, 10 seconds later, every minute and on a graceful stop, on every replica (the
  `license_clock` background job). The recorded time also advances by the time the server
  has actually run, so holding a set-back clock does not stop it. No new table and no
  configuration key.
- A host clock more than 24 hours behind that recorded time judges the licence at the
  recorded time less 24 hours instead of at the host clock. A licence that is expired at
  that time stays expired, however far the clock was set back. A licence still in date at
  that time keeps granting, and the server logs `WARNING: License clock mark: this host's
  clock (...) is ... behind the latest time this deployment has recorded (...)`; the same
  warning is in the licence status reason. Correct the clock to clear it. The server always
  starts, and secrets access and features that need no licence are never affected.
- The first time is recorded after the server has run for an hour, on the first start after
  the upgrade as on a new install, so a wrong clock at first boot that is corrected within
  that hour leaves no trace. Nothing changes for a deployment whose clock is right. Replicas
  within 24 hours of each other do not affect each other.
- A forward clock step of more than an hour is recorded only after it held: for an hour
  when seen at start (a fast boot clock, or a downtime longer than an hour), for 24 hours
  when the clock jumped while the server was running. If a wrong future time was recorded anyway,
  correct the clock, stop every replica and run
  `keyorix-server admin license-clock-reset` (offline, audited). See
  [operator/licence-clock.md](../operator/licence-clock.md).
- `keyorix license status`, `license install` and `bundle import` read no server state and
  still judge a licence by the host clock alone.
