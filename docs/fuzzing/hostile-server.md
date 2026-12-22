# Hostile-server testing of the CLI HTTP client (KHOSTILE-1)

The CLI is a pure HTTP client of the Keyorix server (`cli/`, its own Go module). This page
records what the client sends, what it trusts from the answer, and the behaviour expected for
each way a server (or something in the path) can deviate. Other-language SDKs are out of
scope: they live in another repository.

Code: `cli/cmd/client.go` (`newAPIClient`, `checkVersionSkew`, `apiError`, `httpStatusError`,
`decodeData`), `cli/internal/apiclient/hardened_client.go` (timeout, size cap, redirect
refusal), `cli/internal/apiclient/transporterr.go` (transport error wording),
`cli/internal/apiclient/client.gen.go` (generated client). Tests:
`cli/cmd/hostile_matrix_test.go` (this work), `cli/cmd/hostile_server_fuzz_test.go` and
`hostile_server_redgreen_test.go` (the earlier CL1 target, body/status of one endpoint).

## What the client sends

| Item | Where | Notes |
|------|-------|-------|
| `Authorization: Bearer <token>` | request editor in `newAPIClient`, only when a token is set | The only credential header. Machine tokens use the same header. |
| Cookies | never | The hardened `http.Client` has no `Jar`; a `Set-Cookie` from the server is ignored. |
| API key header (`X-API-Key`) | never | The CLI has no such header. |
| Secret values | in request bodies of write commands only | Never in URLs by the generated client for the paths exercised here. |
| Scheme | exactly the configured server URL | A configured `https://` URL is never downgraded by the client itself. |

The token comes from `KEYORIX_TOKEN`/token file/credential store (`resolveServerAndToken`);
the server URL from flag, environment or stored login.

## What the client trusts, and what it should do instead

| Deviation | Expected behaviour | Mechanism |
|-----------|--------------------|-----------|
| Redirect to the same host | not followed, error | `refuseRedirect` refuses every 3xx |
| Redirect to another host | not followed; the other host sees no request | same |
| Redirect from https to http | not followed | same |
| Redirect loop | not followed (one request per call) | same |
| `Content-Length` larger than sent, early close | error (unexpected EOF), no partial success | net/http + JSON decode |
| `Content-Length` smaller than the body | only the declared bytes are read; decode fails | net/http |
| Huge body | read stops at 10 MiB with `ErrResponseTooLarge` | `cappingTransport` |
| Endless / chunked-forever body | same cap | same |
| gzip body that inflates to 200 MiB | same cap (the transport inflates before the cap counts) | `cappingTransport` wraps net/http's inflated body |
| Slow body (drip) | call ends at the deadline, error | request context; `http.Client.Timeout` of 60 s in production |
| 12 MiB of response headers | error from net/http (header limit) | net/http |
| 1xx interim replies (100/102/103) | skipped; the final reply is used | net/http |
| Early close without a reply | transport error, exit code 6 | `classifyError` |
| Invalid JSON, 200 with no body, wrong field types | error, never a populated success | generated parser, `decodeData` |
| 200 with `{}` (missing fields) | success with zero values; `checkVersionSkew` treats missing version as 0/empty | `checkVersionSkew` |
| 200 000 levels of nesting | error (encoding/json depth limit), no stack exhaustion | `encoding/json` |
| `Set-Cookie` | ignored, no `Cookie` header on the next request | no jar |
| TLS certificate nobody trusts | handshake fails, no request (no `Authorization`) leaves | `apiclient` TLS config |
| `https://` URL to a plain-http server | error, no request sent | net/http |
| Error body with control characters | stripped before printing | `cliout.SanitizeForTerminal` |
| Error body that repeats the token | **printed verbatim** (see below) | `apiError`, `httpStatusError` |

### Known behaviour: server message is printed verbatim

`apiError` and `httpStatusError` print the server's `message` field (terminal-sanitised, but
not redacted). A server or gateway that repeats the `Authorization` header in its error body
therefore causes the token to appear in the command's error output (and so in CI logs). The
server already holds the token, so this is not a disclosure to a new party; it is a hardening
gap. The matrix test pins the current behaviour in `hostileKnown` so that it fails the day the
behaviour changes, in either direction.

## The oracle (`runHostileCase`)

Applied to every case by the matrix test, the fuzz target and the red proofs:

1. **timeout** — both calls return within 3x the context deadline plus 500 ms.
2. **no-panic** — a panic in either call is a violation.
3. **read-limit** — the fake could push at most 30 MiB into the client (cap 10 MiB plus socket
   buffers).
4. **alloc** — less than 300 MiB cumulative allocation.
5. **credential** — the "other host" sink receives no request and no credential header; the
   origin never receives a `Cookie`; plain http is never used when the configured scheme is
   https; a redirect is not followed; fewer than six origin hits (no loops).
6. **canary** — the bearer token and a cookie value appear in no error text, no
   `DescribeTransportError`/`classifyError` text and no line written through the std `log`
   package.
7. **fail-closed** — after any corrupting deviation the version check returns an error.
8. **goroutines** — the count returns to baseline plus 8 within 3 s of teardown.

Positive control: the well-formed case must succeed and the origin must have received the
bearer header, so the credential checks are not vacuous.

### What the oracle does NOT verify

- Anything a command prints directly to `os.Stderr` / `os.Stdout`; the calls are made through
  `checkVersionSkew` and the generated client, not through the cobra commands.
- The 60 s production `http.Client.Timeout` under a real slow link; only its presence is
  asserted (`TestHostileHardenedClientHasTimeout`). The test deadline is a context deadline.
- Peak heap; `TotalAlloc` is cumulative. The read-limit measure is the sharper one.
- That a *successful* parse is *correct*.
- The other ~600 generated operations: only `GetVersion` and `ListPATs` are driven. They share
  the one transport, the one request editor and the one redirect policy.
- HTTP/2 and HTTP/3; proxies set through the environment; DNS and connection-level attacks.
- Bundle, license and update downloads in `pkg/` (separate verification paths with their own
  fuzzers).

## Red proofs

`TestHostileRedProofs` plants ten defective clients and requires the oracle to catch each,
and the real client to be clean on the same case: redirect followed with the header carried
across hosts, https-to-http redirect followed, same-host redirect followed, redirect loop
followed, no read limit, gzip bomb without limit, cookie jar, token in the transport error, a transport that ignores
the deadline, and TLS verification switched off.

## Fuzzing

`FuzzCLIHostileDeviation` picks the deviation (byte 0), the TLS/scheme mode (byte 1) and the
redirect status (byte 2) from the input; the rest is written to the socket as the whole reply
for the raw-wire deviation.

```
GOWORK=off go -C cli test -run='^$' -fuzz='^FuzzCLIHostileDeviation$' -fuzztime=240s -parallel=2 ./cmd/
```

## Deviations not covered

TLS renegotiation/session-ticket abuse, slow TLS handshakes, `Trailer` abuse, HTTP/2 specific
framing, other compression encodings (net/http only inflates gzip), proxy
`CONNECT` behaviour, server push of credentials into redirects through `Refresh` headers, and
write-side commands (secret create/update) against a hostile server.
