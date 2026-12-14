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
  address has no port, so new connections do not get fresh buckets.
- **Per replica.** Buckets live in the memory of one server process. A restart resets
  them, and N replicas behind a load balancer allow N times the budget to one principal.
  Size the numbers per replica.
- **After authentication.** The budget runs after the credential check. A request with a
  missing or wrong credential is refused first (and counts against the separate per-IP
  failed-token budget), so an unauthenticated caller cannot spend an authenticated
  principal's bucket, even from the same address.
- **Never limited.** `/health`, `/readyz`, `/api/v1/version`, `/status` and `/metrics` are
  outside the budget, so probes and scrapes keep working under load.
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
