## Sessions end 12 hours after login by default

`session.absolute_ttl` now defaults to `12h` (ADR-135 D1). Before, a config without it, or with it set to `""`, had no ceiling: a session could be refreshed forever. Now every new session ends 12 hours after sign-in, and the default 24h access window is cut to that. Users of the web UI see "Your session has ended. Sign in again to continue." on the sign-in page; the CLI answers `keyorix login` as the next step, as it does for any expired session.

- **Configs that already set a duration** (the shipped template writes `absolute_ttl: "12h"`): nothing changes.
- **Configs with no `session` block, or `absolute_ttl: ""`:** sessions now end 12h after sign-in. To keep sessions refreshable forever, set `absolute_ttl: "0"`. The server then logs at every start `WARNING: session.insecure_disable_absolute_ceiling is in effect (true) ...`, and `keyorix admin validate --posture` lists it as a deviation, like the other weakened settings.
- **An unparseable or negative value** is still refused at start-up; nothing reads it as "no ceiling" any more.
- **Sessions open at the upgrade:** a session created without a ceiling keeps working until its current access window ends (at most `access_ttl`, 24h by default). At its first refresh after the upgrade it gets a ceiling of its creation time plus `absolute_ttl`. If that time has already passed, the refresh is refused and the user signs in again; otherwise the session ends at that time. No database migration is involved. With `absolute_ttl: "0"` such sessions keep no ceiling.
