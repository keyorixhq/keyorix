## Per-principal request budgets are on by default

**What changes.** A server config without `server.http.ratelimit` and `server.grpc.ratelimit`
keys now limits each authenticated principal (user or machine identity) to:

| Transport | Requests per second | Burst |
|---|---|---|
| HTTP | 50 | 100 |
| gRPC | 25 | 50 |

Before, leaving the keys out left the budget off. The numbers are the ones the Helm chart's
`secureBaseline` profile and the shipped config templates already wrote, so an install from
those files sees no change. The budget is kept in the memory of each server process: with N
replicas one principal can make N times the budget in total, and a restart resets it.

**What a client sees.** A request over the budget is not processed. HTTP answers
`429 Too Many Requests` with `Retry-After: 1` and a JSON body whose `error` is `RateLimited`;
gRPC answers `ResourceExhausted`. `/health`, `/readyz`, `/api/v1/version`, `/status` and
`/metrics` are never limited. `keyorix_rate_limit_rejections_total{limiter="principal"}`
(HTTP) and `{limiter="grpc_principal"}` (gRPC) count the refusals, so you can see after the
upgrade whether any caller hits the budget.

**Check before you upgrade.** A job that makes many requests with one credential can now be
throttled: more than 50 requests per second sustained (or 100 at once) over HTTP, or 25 (or
50) over gRPC. Typical cases are a bulk import or sync with many mappings through one token.
Give such a job its own machine identity, make it retry on 429 after `Retry-After`, or raise
the numbers.

**Raise the budget.**

```yaml
server:
  http:
    ratelimit:
      requests_per_second: 200
      burst: 400
```

**Turn it off** (only when something in front of Keyorix already limits callers):

```yaml
server:
  http:
    ratelimit:
      enabled: false
  grpc:
    ratelimit:
      enabled: false
```

The server then logs a notice at start, and `keyorix-server admin validate --posture` reports
`server.insecure_disable_api_ratelimit` as in effect. Leaving the keys out no longer does.

**Stricter numbers.** While a budget is on, a written `requests_per_second` or `burst` of
zero or less now stops the server at start with a message naming the key and pointing to
`enabled: false`. Before, `requests_per_second: 0` silently turned the budget off and
`burst: 0` fell back to the rate. A `requests_per_second` written without `burst` still
behaves as before (burst equals the rate).

Reference: [Per-principal request budgets](../operations/api-rate-limits.md).
