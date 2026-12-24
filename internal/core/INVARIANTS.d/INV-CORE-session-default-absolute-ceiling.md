- **INV-CORE-session-default-absolute-ceiling** With no `session` block in the config every
  interactive login (password, TOTP, passkey second step, passwordless passkey, OIDC, SAML)
  mints a session whose `absolute_expires_at` is login + 12h, and the default 24h access window
  is cut to it; only an explicit `session.absolute_ttl: "0"` turns the ceiling off, and an
  unparseable or negative value falls back to 12h, never to "no ceiling". A session stored
  without a ceiling (minted before the default existed, or while it was "0") gets
  `created_at` + the configured ceiling at its first refresh: past that time the refresh is
  refused and the row deleted, otherwise the replacement row carries it. Impersonation
  sessions keep their own rule and are not backfilled. Why: ADR-135 D1. Guard:
  internal/config `TestSessionConfig_AbsoluteTTLDefaultIs12h`; internal/core
  `TestDefaultConfig_EveryLoginMintsA12hCeiling`,
  `TestRefreshSession_LegacyRowWithoutCeilingIsBackfilledFromCreatedAt`,
  `TestRefreshSession_LegacyRowPastBackfilledCeilingIsRefused`,
  `TestRefreshSession_UpgradeBackfillsCeilingOnRealStores` (SQLite and PostgreSQL).
