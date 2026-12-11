## Sessions end at the configured ceiling; MFA-required projects need a second-factor session

**Session ceiling.** When `session.access_ttl` is longer than `session.absolute_ttl`, a session now ends at `absolute_ttl` instead of lasting the whole access window. With the shipped template (`access_ttl: "24h"`, `absolute_ttl: "12h"`) users sign in again 12h after login instead of 24h. To keep the old length, set `absolute_ttl` to the access window or to `""` (no ceiling).

**Per-project MFA.** A project with `require_mfa` now requires the session itself to have been opened with a second factor (TOTP, recovery code or WebAuthn). Sessions opened before the upgrade, SSO sessions and impersonation sessions do not carry one: their users get `ProjectMFARequired` (HTTP 403, gRPC `PermissionDenied`) on those projects and must sign in again with their second factor. PATs and machine identities are exempt as before.

**gRPC behind a proxy.** `server.grpc.trusted_proxies` now takes effect (it used to log a warning and be ignored). If it is set, the client address on gRPC calls from a listed proxy comes from `x-forwarded-for` / `x-real-ip`, which changes what the token IP allowlist and rate limits see. Remove the key if your gRPC proxy does not set these headers itself.

**Schema epoch 13.** Three nullable/defaulted columns are added (`sessions.second_factor`, `personal_access_tokens.parent_pat_id`, `machine_identity_credentials.issued_by_credential_id`); a rolling upgrade is safe.
