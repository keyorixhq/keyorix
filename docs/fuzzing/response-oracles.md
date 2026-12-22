# Response oracles: passive checks on a recorded (request, response)

The handler fuzz targets and the oracle-retrofit replay (see `oracle-retrofit.md`,
`handler-oracle-coverage.md`) already ask: never 5xx, body matches the OpenAPI schema,
no canary secret in the answer. They do not ask whether a *successful or error* answer
gives away information about the server. This list is the set of passive checks that can
run offline on one recorded `(request, response)` pair, in the style of the ZAP passive
scan rules and of EvoMaster's response oracles. No traffic is sent; nothing is mutated.

Implementation: `internal/fuzzutil/resporacle` (`Check(req, resp) []Finding`). One
function per row. Off by default; switch on with `KX_RESPONSE_ORACLE=1` (sweep fuzz
target and retrofit policy replay in `server/http`).

A finding carries a class, a severity hint (`high|medium|low|info`), the byte offset
and length of the match (or the header name) and a sha256 prefix of the evidence.
**Response bytes are never stored in a finding**: only offsets, class names and digests.

| class | check | severity hint | does NOT verify |
| --- | --- | --- | --- |
| `stack-trace` | Go panic or goroutine dump text (`goroutine N [running]:`, `panic:`, `runtime.gopanic`, `created by`) | high | a trace in a log is not seen; a trace paraphrased into JSON keys is missed |
| `go-path` | Go source file paths (`/x/y.go:123`), module paths (`github.com/keyorixhq/keyorix/...`), `/usr/local/go`, `GOROOT` in a body | medium | paths with other extensions, or built with `-trimpath` |
| `sql-error` | SQL error fragments (`SQLSTATE`, `pq:`, `syntax error at or near`, `no such table`, `violates ... constraint`, `sqlite3:`, `gorm`) | high | errors translated into custom wording |
| `internal-host` | RFC 1918, loopback, link-local IPs and `.internal`/`.local`/`.svc` / `cluster.local` host names in a body or a `Location`/`Server` header | medium | public IPs of internal machines; the request's own Host echoed back is excluded |
| `missing-header` | absent `X-Content-Type-Options: nosniff`, `Content-Security-Policy` (HTML responses), `Cache-Control: no-store` (secret-bearing routes), `Strict-Transport-Security` (only when `req.TLS != nil` or `X-Forwarded-Proto: https`) | low (no-store on a secret: medium) | whether the value is strong; only presence and, for no-store, the token |
| `cookie-flags` | each `Set-Cookie` lacks `Secure` (on TLS), `HttpOnly` or `SameSite` | medium | cookie scope, `__Host-` prefix, lifetime |
| `verbose-header` | `Server` with a version number, `X-Powered-By`, `X-AspNet-Version` | low | banners set by a proxy in front of the process |
| `version-disclosure` | a version string or directory listing (`Index of /`, `<title>Directory listing`) in a body | low | versions only in a deployed binary's `--version` |
| `cors-credentials` | `Access-Control-Allow-Origin: *` together with `Access-Control-Allow-Credentials: true`, or a reflected `Origin` with credentials | high | preflight behaviour that the recorded pair did not exercise |
| `existence-shape` | `ExistenceShape(absent, forbidden)`: the two answers (same caller) differ in status, body shape or header names | medium | timing (see `existence_cost_oracle_fuzz_test.go`); needs a pair, so it is not part of `Check` |

`existence-shape` reuses `retrofit.LeakVerdict` from ORACLE-RETROFIT-1 (identity swap
and existence leakage live in `internal/fuzzutil/retrofit/policy.go`, driven by
`server/http/oracle_retrofit_policy_test.go`). This package does not duplicate that
logic; it only exposes it as a `Finding`.

## What the oracle as a whole does not verify

- Anything about the request side (injection, SSRF): this is response-only.
- Confidentiality of *values* (that is the canary oracle, G3).
- TLS configuration, redirects across hosts, anything needing a live connection.
- A clean `Check` result does not mean the handler is safe, only that none of these
  pattern classes occurred in this one answer.
- Patterns are regexes: an expected false-positive class is a documented `EXPECTED`
  (for example a docs page that legitimately quotes a SQL error) and is classified in the
  private survey, never silenced in the oracle.

## Classification used by the survey

`DEFECT` (the server leaks), `HARDENING` (header or flag missing, no leak), `EXPECTED`
(with the reason), `ARTEFACT` (the test harness caused it: recorder without TLS,
synthetic request). Survey hits are listed only in the private report.
