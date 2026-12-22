# Validate/use pairs that need a live reverse proxy (runbook, not run)

Goal: where a reverse proxy (for example Caddy) sits in front of the Go server, the proxy and Go
must read each request the same way. The in-repo harnesses model Go on both sides
([`validate-use.md`](validate-use.md)); these checks need the real proxy. Nothing here was run:
no proxy was started. Send each request raw (for example `printf ... | nc host port`, or a client
that does not normalise), once with the proxy and once straight to the Go listener, and compare
what the server records (the audit log or a debug echo build) with the proxy's own log.

| # | Raw request | What must match |
|---|---|---|
| 1 | `POST /api/v1/user-roles` with a body of two `project_id` keys, then the same with a differently-cased name | Scope the server authorised equals scope it granted (audit row). Proxy must pass the body byte for byte (no JSON rewriting or dedup). |
| 2 | Same route, body with a second JSON value after the first (`{...}{...}`) | Direct and proxied result identical (route refuses). |
| 3 | `GET /x/a%00b`, `GET /x?q=a%00b`, a body holding `\u0000`, one holding a raw 0x00 byte | Same 400 direct and proxied; the proxy does not strip or decode `%00` before Go. |
| 4 | Path forms: `/api/v1//users`, `/api/v1/users/../roles`, `/api/v1/users%2f..%2froles`, `/api/v1/users;x=1`, trailing dot-segment, backslash | Route Go dispatches equals the route the proxy's path matcher and any proxy-side access rule used. A proxy rule that blocks or allows by path must see the same path as chi. |
| 5 | Host header forms: uppercase, trailing dot, `host:port`, two Host headers, absolute-form request target (`GET http://other/ HTTP/1.1`) | Host the server uses for redirects, cookies and the SSO completion check equals the host the proxy matched. |
| 6 | `X-Forwarded-For` / `Forwarded` duplicates, spaces, IPv6 with zone, IPv4-mapped IPv6 | Client IP the rate limiter and the CIDR allow-list read equals the proxy's own view; only the configured trusted proxy may set it (`FuzzClientIPParsing` models Go only). |
| 7 | `GET /api/v1/auth/sso/<provider>/begin?return_to=` with `//`, `/\`, `%2f%2f`, CR LF, tab; then follow the completion 302 | `Location` the proxy emits equals the `Location` Go wrote (proxy rewrite rules, `handle_response`, must not alter it); fragment carries `return_to` once. |
| 8 | `Content-Length` plus `Transfer-Encoding: chunked`, duplicated `Content-Length`, a `Transfer-Encoding` with odd spacing | Request framing is refused or normalised identically; the body Go reads equals the body the proxy inspected (relevant to any proxy-side body match). |
| 9 | Header names with underscore, obs-fold, duplicate `Authorization` | Credential Go authenticates equals the one the proxy logged or forwarded. |
| 10 | HTTP/2 downgrade to HTTP/1.1 upstream: pseudo-header `:path` with spaces or `\r\n` | Proxy refuses, or Go sees the same path. |

Record for each: raw bytes sent (as a hash plus a file path, not pasted inline), proxy version and
config hash, status direct versus proxied, and the server-side fact. A mismatch is classified by
which side is the authority for the decision (the proxy for edge rules, Go for authorisation); a
mismatch that changes an authorisation fact is a CANDIDATE until reproduced three times against
the shipped proxy config.
