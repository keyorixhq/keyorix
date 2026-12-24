## Sessions end at the configured ceiling; MFA-required projects need a second-factor session

**Session ceiling.** When `session.access_ttl` is longer than `session.absolute_ttl`, a session now ends at `absolute_ttl` instead of lasting the whole access window. With the shipped template (`access_ttl: "24h"`, `absolute_ttl: "12h"`) users sign in again 12h after login instead of 24h. To keep the old length, set `absolute_ttl` to the access window or to `"0"` (no ceiling; an empty or missing `absolute_ttl` now means 12h, see "Sessions end 12 hours after login by default").

**Per-project MFA.** A project with `require_mfa` now requires the session itself to have been opened with a second factor (TOTP, recovery code or WebAuthn). Sessions opened before the upgrade, SSO sessions and impersonation sessions do not carry one: their users get `ProjectMFARequired` (HTTP 403, gRPC `PermissionDenied`) on those projects and must sign in again with their second factor. An account that signs in only through SSO, with no local password and TOTP or WebAuthn, cannot open such a session yet and is refused on those projects until that is supported. PATs and machine identities are exempt as before.

**gRPC behind a proxy.** `server.grpc.trusted_proxies` now takes effect (it used to log a warning and be ignored). If it is set, the client address on gRPC calls from a listed proxy comes from `x-forwarded-for` / `x-real-ip`, which changes what the token IP allowlist and rate limits see. Remove the key if your gRPC proxy does not set these headers itself.

**Tokens minted by tokens.** A PAT created with a PAT, and a machine token one machine issues for another, are revoked with the token that created them. Suspending or revoking a machine identity also revokes the tokens its credentials issued for other machines; re-activating a suspended identity does not bring those tokens back, so issue new ones.

**Schema epoch 13.** Three nullable/defaulted columns are added (`sessions.second_factor`, `personal_access_tokens.parent_pat_id`, `machine_identity_credentials.issued_by_credential_id`); a rolling upgrade is safe.
