# ADR-066: Network (IP/CIDR) allowlist for personal access tokens

## Status

Accepted. Extends the PAT least-privilege model (ADR-042: scopes + project/environment
confinement) with a network dimension.

## Context

A personal access token is a bearer credential: whoever holds the string can use it. ADR-042
narrows *what* a token can do (permission scopes, project/environment confinement), but not
*from where* it can be used. A token leaked from CI logs, a laptop, or a `.env` file is
fully usable from anywhere on the internet until it is noticed and revoked. Regulated buyers
(NIS2 Art. 21 access control, DORA, ENS `op.acc.*`) routinely require that machine
credentials be usable only from known networks.

## Decision

Add an optional **CIDR allowlist** to a personal access token. When set, a request
presenting the token is accepted only if its source IP falls within one of the listed CIDR
blocks; otherwise it is denied with `403`.

- **Storage.** `PersonalAccessToken.AllowedCIDRs` — a JSON `[]string` of CIDRs (a bare IP is
  normalised to a `/32`/`/128` host route). Empty = no restriction (the back-compat
  default). CIDRs are validated at creation; an invalid block is rejected.
- **Enforcement at the auth boundary, on every transport.** The allowlist rides on the
  resolved `PATRestriction`, and the source IP is checked against it **on every request** —
  including HTTP cache hits, since the same token may arrive from different IPs. Both
  transports enforce it: the HTTP authentication middleware (`RemoteAddr`) and the gRPC
  auth interceptor (the gRPC peer address) — so the restriction cannot be bypassed by
  switching from HTTP to gRPC. It **fails closed**: an undeterminable or unparseable source
  IP is denied.
- **The source IP is the TCP peer (`RemoteAddr`) unless the peer is a configured trusted
  proxy; a forwarding header from any other peer is ignored** (`X-Forwarded-For` is
  attacker-controlled and would make the control trivially bypassable). The peers whose
  headers count are listed in `server.http.trusted_proxies` and `server.grpc.trusted_proxies`,
  and both transports resolve the client with the same function (`middleware.ClientIPForPeer`;
  on gRPC `TrustedProxyInterceptor` replaces the peer address only when the peer is trusted),
  so the rule cannot differ between HTTP and gRPC
  (`TestTrustedProxyInterceptor_SameRuleAsHTTP`). With both lists empty the source IP is the
  TCP peer. A deployment behind a reverse proxy either lists it under the listener it
  connects to or terminates so `RemoteAddr` is the real client (e.g. PROXY protocol).
- **Surface.** `keyorix pat create --allowed-cidr 10.0.0.0/8` (repeatable), the
  `allowed_cidrs` field on the create API and token list, and a `from=…` segment in the CLI
  token-scope summary.

## Alternatives considered

- **Trust `X-Forwarded-For` from any peer.** Rejected: a security control keyed on a
  spoofable header is no control. It is honoured only from a peer in the explicit
  trusted-proxy list of that transport (see above); `RemoteAddr` is the safe default.
- **Enforce inside `ValidatePATToken` (the DB lookup).** Rejected: the result is cached, and
  the network check must run per-request against the live source IP, so it belongs at the
  per-request middleware chokepoint, after the (possibly cached) identity is resolved.
- **A global network policy instead of per-token.** Useful but coarser; per-token matches the
  ADR-042 least-privilege model and lets one workload's CI token be pinned without
  constraining interactive admins.

## Consequences

- Additive and behaviour-neutral by default: a token with no allowlist behaves exactly as
  before. ~~The column is added by AutoMigrate;~~ *Corrected by Amendment 2026-12-24: the
  column (`allowed_c_id_rs`) is already in the table of the oldest supported upgrade
  source (v0.91.0); it is not added by the migration step.* Existing rows with an empty
  value mean "no restriction".
- Fail-closed: a misconfigured allowlist (or a proxy that hides the client IP) locks the
  token out rather than failing open — the safe direction for a credential control.
- Composes with ADR-042: a token can be simultaneously permission-scoped, project/environment
  confined, and network-restricted.
- A natural follow-up is the same allowlist on machine-identity tokens (ADR-023), which
  reuses `IPInCIDRs` and the same enforcement seam.

## Amendment 2026-12-24 (ADR-AMEND-1): column origin and check order

- The allowlist column was part of the PAT table before v0.91.0, the oldest
  upgrade source covered by the upgrade snapshots (SQLite and PostgreSQL);
  `migrate_auth.go` does not add it. An empty value means no restriction.
- The allowlist is checked after the token is validated: a revoked or expired
  PAT is refused as such from any address. See the PAT lifecycle amendment in
  [ADR-027](adr-027-personal-access-tokens.md). Tests for the allowlist itself:
  `TestAuthentication_PATNetworkAllowlist`, `TestAuthentication_PATNetworkAllowlist_RefreshesOnCacheHit`
  (`server/middleware/auth_test.go`), `TestAuthInterceptor_PATNetworkAllowlistOverGRPC`
  (`server/grpc/interceptors/auth_test.go`).
