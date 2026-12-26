### Security
- **A suspension can no longer be undone by the suspended user's own request in flight.** ChangePassword, the setup-link consume and the password-expiry gate at login decided the account's next state from a row read before their transaction and wrote it unconditionally, so a suspension committed in between was reverted (the account usable again, no `account.reactivated` audit row). They now write only if the state is still the one they read. A password change or link consume that finds the account suspended (or deprovisioned) is refused and changes nothing; the login is denied. A state that moved to one that does not block login is decided again (a password change still clears `password_reset_required`).

### Documentation
- **ADR-139: a restricting decision wins a race with a permitting write (as built).** `docs/adr-139-restricting-decision-wins-a-race.md` records decision D-5 and names the tests that pin it.

### Testing
- New forced-interleaving tests for the three races on SQLite and PostgreSQL (`internal/core/account_state_race_c12_test.go`) and a guard that lists every remaining core caller of the plain `SetAccountState` with a checked reason (`TestPlainSetAccountState_EveryCallerIsClassified`, report-only on its first day).
