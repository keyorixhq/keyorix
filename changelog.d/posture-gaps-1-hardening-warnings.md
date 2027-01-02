### Added

- `keyorix-server admin validate --posture` warns about settings that are
  accepted but leave a control effectively off: `password_policy.history_count: 0`
  and `reject_personal_info: false`; an SSO provider whose `default_role` is an
  administrator role while `auto_provision` is on; `security.login_lockout` with
  `max_attempts` above 20 or a window or cooldown below one minute;
  `audit_checkpoints.schedule` above 24h; a `trusted_proxies` entry that matches
  every address; a listener rate limit above 1000; `break_glass.max_ttl` or
  `default_ttl` above 24h; `oidc.issuers[].max_token_age_seconds` above 86400;
  `classification.restricted_mfa_stepup_window_minutes` above 60;
  `credential_delivery.setup_token_ttl` above 7 days; and
  `dynamic_secrets.max_lease_ttl` above 90 days. These are warnings: they do not
  change the exit code or how the server starts. The full list is in
  `docs/security/hardening-guide.md`.
