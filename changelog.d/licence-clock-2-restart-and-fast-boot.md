### Fixed

- Licence clock mark: restarting the server more often than the old hourly record no longer freezes the mark. The server now records its running time 10 seconds after start, every minute and on a graceful stop, so a set-back clock held below the mark degrades the licence despite a restart loop (#5970).
- Licence clock mark: a host clock that is fast at boot (before NTP corrects it) is no longer recorded at once. A start step of more than an hour past the mark now waits a day of steady running like any other forward jump, so a fast boot clock that is corrected leaves no trace and needs no `license-clock-reset` (#5971).
