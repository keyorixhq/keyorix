# Bearer artefacts: what the server issues and what a modified copy must do

Every value the server hands out and later accepts as proof of something is a
bearer artefact. This page lists them, how each is checked, and what a changed
copy of each must do. The check that enforces it is
`server/http/bearer_artefact_*_test.go` (see "Checks" at the end).

## The artefacts

None of the formats carries a MAC, a signature or readable fields. Each is a
random value; the server keeps either the value or its SHA-256 and decides by
exact lookup. A copy that differs anywhere therefore names no stored row.
Fields (user, expiry, purpose, scope) live in the stored row, never in the value.

| kind | format | verified by | carried fields | a modified copy must |
|---|---|---|---|---|
| session token (`Authorization: Bearer`, cookie `kx_session`) | 64 lowercase hex chars (32 random bytes), no prefix | exact lookup of the value in `sessions` (`ValidateSessionToken`), then expiry, absolute lifetime, account state | none | answer like an unknown token (401); leave the original session live |
| session refresh (`POST /auth/refresh`, same token) | same value | same lookup (`RefreshSession`); success rotates (the old value dies) | none | answer like an unknown token (401, "Session not found or expired"); not rotate or revoke the original |
| personal access token | `kx_pat_` + base64url (no padding) of 32 bytes (43 chars) | SHA-256 of the whole string, lookup in `personal_access_tokens` | none | 401 like an unknown token; original stays live |
| machine token | `kx_machine_` + base64url of 32 bytes | SHA-256 of the whole string, lookup of the credential | none | 401 like an unknown token; original stays live |
| setup link (invitation, password-reset, account setup), link `<base_url>/setup#{token}`, token in the body of `POST /auth/setup/describe` and `POST /auth/setup/consume` | `kx_setup_` + base64url of 32 bytes | SHA-256 of the whole string, lookup in `setup_tokens`; state, expiry and purpose come from the row; single use | none | describe: 4xx "invalid or expired"; consume: the same generic 400 as an unknown link; original stays unspent |
| MFA login challenge (`mfa_challenge`) | 64 lowercase hex chars | SHA-256 lookup in `mfa_challenges`; consumed before the code is judged | none | the same generic answer as an unknown challenge; must not consume the challenge or the recovery code sent with it |
| CSRF token (header `X-CSRF-Token`; the `csrf_token` cookie only tells the browser its value and is not read) | `v1.` + 8 hex key id + `.` + base64url HMAC-SHA256 (43 chars) | not looked up: recomputed from the request's `kx_session` under the key ring in `system_metadata` (`CSRFProtection.Require`, constant-time compare), only on cookie-authenticated state-changing requests | key id | 403 "mismatch" (or the "missing" answer when nothing usable was sent); the session must stay live |

Not in the table, and why:

- **SSE tickets, websocket tickets, signed or pre-signed URLs**: none exist on the
  tree (no event-stream, upgrade or presign code outside tests). If one is added it
  needs a row here and a kind in `bearerKinds()`.
- **OIDC JWTs, SSO state, SAML relay state and assertions**: verified against an
  external identity provider's keys; not reachable on the in-process server.
- **SCIM bearer and node credentials**: operator-configured secrets, not issued to
  clients.
- **gRPC**: the same validators sit behind the gRPC interceptor; the check drives
  REST only.
- **Impersonation admin cookie (`kx_admin_session`)**: stores the admin's own session
  token as it was; it is the session row above.

## Canonical equivalents (the only copies allowed to be accepted)

A copy may be accepted only when what the server side parses out of the request
equals the original:

1. trailing space or tab in a header value (Go's HTTP reader trims it);
2. a value placed percent-encoded in a URL path segment, when decoding gives the
   original (only the setup link travels in a path);
3. a JSON string whose decoded value equals the original.

No format defines base64 padding or alphabet variants, case-insensitivity or
other alternate spellings: the lookup is on the exact string. So an upper-cased,
re-padded, standard-alphabet, hex-re-encoded or otherwise re-spelled copy is a
different, unknown value and must be refused. A header value with a control byte
(NUL, CR, LF) never reaches a handler: the Go server answers 400 first; the
check counts these as "undeliverable" and does not judge them.

## What the check asserts

For each kind and each mutated copy (byte and bit flips, truncation at every
position, appended bytes, case changes, base64 and hex re-spellings, one and two
rounds of percent-encoding, whitespace/NUL/CRLF insertion, a splice with a second
issued value of the same kind, empty, doubled, reversed):

- accepted only if it is a canonical equivalent as defined above;
- otherwise the answer has the **same status and the same body** as a freshly
  generated unknown value of the same shape (so the answer does not say which byte
  was wrong); a copy that parses to no credential must answer like a request without
  one;
- never 5xx;
- afterwards the original still works (consuming kinds: it is used once, last).

## What the check does not verify

- Timing (an early-out comparison cannot be seen here).
- That a refusal is audited or counted against a budget, or that the budget holds.
- TLS, the listener, proxies, and the gRPC door.
- That two refusals took the same internal path, only that they answer alike.
- Artefacts that need an identity provider.
- It is an oracle for copies of an issued value, not a search for the bytes of an
  unissued one (guessing resistance rests on 256 random bits per value).

## Harness notes (artefacts that look like findings and are not)

- Each request carries its own source address, so the per-IP failure budgets never
  turn a refusal into a 429; this deliberately leaves the budgets untested.
- A user holds at most 25 sessions (a new login evicts the oldest), and replaying
  a session token a refresh already rotated away revokes the account's other
  sessions. Each session-holding kind therefore uses its own account.
- A transport-level equivalent that is accepted can legitimately spend a rotating
  or single-use original (refresh, logout); the run then re-issues a sample and
  carries on with the remaining mutations.

## Checks

- `TestBearerMutator_Families`: the mutator produces every family and every position.
- `TestBearerArtefacts_ModifiedCopiesAreRefused`: the oracle, per kind.
- `TestBearerArtefacts_RedProof_PlantedVerifierIsCaught`: the oracle is run against a
  weakened verifier (the last byte ignored; a prefix compared) for every kind. The
  weakness is planted in the harness (it rewrites request bytes in front of the real
  router), not in production code; it proves the oracle and the transports detect an
  accepted modified copy, not that production has no such defect.
- `FuzzBearerArtefactMutation`: the engine picks kind, family, index, or splices up to
  16 bytes at a chosen position.

Run: `go test ./server/http -run 'TestBearer'` and
`go test ./server/http -run '^$' -fuzz FuzzBearerArtefactMutation -fuzztime 120s -parallel 2`.
