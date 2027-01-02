# Per-principal request budgets

Keyorix limits how fast one authenticated principal can call the API. The limit is on by
default: a config file with no `ratelimit` keys gets it. It is a backstop against one
already-authorized caller hammering expensive endpoints, not an authorization boundary.

## Settings

```yaml
server:
  http:
    ratelimit:
      enabled: true          # default true; false turns the HTTP budget off
      requests_per_second: 50   # sustained rate per principal
      burst: 100                # requests a principal may send at once
  grpc:
    ratelimit:
      enabled: true          # default true; false turns the gRPC budget off
      requests_per_second: 25
      burst: 50
```

| Key | Default when absent |
|---|---|
| `server.http.ratelimit.enabled` | `true` |
| `server.http.ratelimit.requests_per_second` | `50` |
| `server.http.ratelimit.burst` | `100` |
| `server.grpc.ratelimit.enabled` | `true` |
| `server.grpc.ratelimit.requests_per_second` | `25` |
| `server.grpc.ratelimit.burst` | `50` |

These are the values the Helm chart's `secureBaseline` profile and the shipped config
templates already use.

- `requests_per_second` and `burst` must be positive integers while the limiter is on. A
  zero or negative number stops the server at start with a message naming the key. To turn
  a limiter off, set its `enabled: false`; the numbers are then not checked.
- If you write `requests_per_second` but not `burst`, the burst equals
  `requests_per_second`.
- `server.insecure_disable_api_ratelimit` is reported as in effect when either listener has
  `enabled: false`. A server that turned the budget off through `enabled: false` logs a
  notice at start; leaving the keys out does not.

## How the budget is applied

- **Key.** One token bucket per principal: `machine:<id>` for a machine identity,
  `user:<id>` for a user (session, personal access token, OIDC or Kubernetes login), and
  `ip:<address>` only for a request that reaches the limiter without a principal. The
  address has no port, so new connections do not get fresh buckets, and an IPv6 address is
  counted by its /64 (an IPv4-mapped address as its IPv4 address).
- **Per replica.** Buckets live in the memory of one server process. A restart resets
  them, and N replicas behind a load balancer allow N times the budget to one principal.
  Size the numbers per replica.
- **After authentication.** The budget runs after the credential check. A request with a
  missing or wrong credential is refused first (and counts against the separate per-address
  failed-token budget, below), so an unauthenticated caller cannot spend an authenticated
  principal's bucket, even from the same address.
- **Never limited.** `/health`, `/readyz`, `/api/v1/version`, `/status` and `/metrics` are
  outside the budget, so probes and scrapes keep working under load.
- **Readiness reflects load only with the admission limit on.** The per-principal budget
  never changes `/readyz`. With `server.admission.enabled: true`, `/readyz` also answers
  `503 {"status":"not_ready","reason":"overloaded"}` when the replica has refused requests
  in each of the last 10 seconds and at least 5% of its admission decisions in that window
  were refusals. It answers `200` again after 15 seconds with no refusal and fewer requests
  in flight than half of `server.admission.max_in_flight`. Two rules keep this from taking
  capacity away:
  - A replica never reports overloaded as the only live replica, and never on SQLite,
    which is single node by design.
  - On PostgreSQL, each replica writes a presence row every 5 seconds (table
    `replica_presence`; a row older than 15 seconds is not live). A replica switches to
    overloaded only if, counting itself, fewer than half of the live replicas are then
    overloaded. So with 2 replicas neither switches, with 3 or 4 one can, and with 5 two
    can. If that decision takes longer than 200 ms, or the database cannot be reached, the
    replica stays ready.

  `/health` never reflects load. The metrics are `keyorix_readiness_overloaded` and
  `keyorix_readiness_overload_transitions_total{to}` ([metrics](metrics.md)).
  [ADR-142](../adr-142-overload-shedding.md) section 8 has the design.
- **gRPC streams.** Opening a stream spends from its own bucket, separate from the unary
  one, with the same numbers.
- Idle buckets are dropped after ten minutes.

## What a client sees

- HTTP: status `429 Too Many Requests` with `Retry-After: 1` and a JSON body whose `error`
  is `RateLimited`.
- gRPC: status `ResourceExhausted` (`too many requests; slow down`).

The request is not processed. Clients should wait and retry; a client that makes bulk calls
with one credential should keep under the rate or retry on 429. The counter
`keyorix_rate_limit_rejections_total{limiter="principal"}` (HTTP) and
`{limiter="grpc_principal"}` (gRPC) counts the refusals; see [metrics](metrics.md).

## Per-address authentication budgets

Separate from the per-principal budget, and not configurable, these bound credential
guessing by source address:

| Budget | Limit | Stored | Over the limit |
|---|---|---|---|
| Login family (password, MFA, WebAuthn, refresh, setup link) | 10 failed attempts per 15 minutes | database, shared by replicas | HTTP 429 |
| Password reset request | 5 per 15 minutes | database | HTTP 429 |
| SSO / SAML login start | 20 per 15 minutes | database | HTTP 429 |
| Failed token authentication (PAT, machine token, session, SCIM token) | burst 10, then 1 per second | memory, per replica | HTTP 429, gRPC `ResourceExhausted` |

- **Address.** An IPv4 address; an IPv4-mapped IPv6 address counts as its IPv4 address; an
  IPv6 address counts by its /64, so every address of one /64 shares one budget. The
  address is the client address after `server.http.trusted_proxies` is applied. Audit
  events still record the full client address.
- **Exact under concurrency.** For the three database budgets the attempt is recorded
  first and the request then counts every other attempt from the address; when those
  have spent the budget it removes its own record and answers 429. So a burst of
  simultaneous requests gets at most the limit through to the credential check. On the
  strict side, a simultaneous burst larger than what is left of the budget can get fewer
  than the limit through; a refused request costs the address nothing.
- **Failed tokens are refused before the lookup.** A request with a token that is not
  cached reserves one unit of the failed-token budget before the database lookup and hands
  it back when the token is valid; with none left it is refused without a lookup. So more
  than 10 simultaneous uncached lookups of different tokens from one address or /64 get 429
  until the ones in flight finish (requests with the same token share one lookup: a busy client
  with one token is not refused when that token's cache entry expires), and once the budget is spent a refilled unit (one per second) pays for each
  further lookup. A client behind
  the same address or /64 as an attacker who keeps the budget spent therefore waits up to
  about a second, or gets 429 and retries, for each token the server has not seen
  recently; a token it already used successfully is cached and served normally.
  (A SCIM token is compared in memory, with no lookup; a wrong one counts against the same
  budget.)
- **Connections are not limited by the server.** Limit connections per client and in
  total at the load balancer or reverse proxy, and through the process's file-descriptor
  limit; see [the timeouts matrix](../security/production-hardening-matrix.d/timeouts.md).
- An operator clears an address's login budget with `keyorix-server admin
  clear-login-lockout`; for an IPv6 address it clears the address's /64.

## Raising or disabling

Raise the numbers for a workload that legitimately needs more from one credential, for
example a sync job with many mappings:

```yaml
server:
  http:
    ratelimit:
      requests_per_second: 200
      burst: 400
```

Turn a budget off only when something in front of Keyorix already limits callers:

```yaml
server:
  http:
    ratelimit:
      enabled: false
```
