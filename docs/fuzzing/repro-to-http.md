# Fuzz reproducers as nuclei templates and ZAP requests (REPRO2NUCLEI-1)

A committed fuzz reproducer is an input to a harness. When the harness drives a
route of the HTTP server, the same request can be sent to a deployed server: a
server-level regression check, and a confirmation that the route is reachable over
the network (a reproducer that only passes in-process proves less). This note lists
which reproducers are HTTP-reachable, how they are converted, and what is not.

Nothing here needs nuclei or ZAP installed. The templates are checked by parsing
them; the requests are replayed against the in-process server the harness tests use.

## Files

| Path | What it is |
|---|---|
| `scripts/fuzzing/repro2http/` | Library: corpus reader, sanitiser, refusal rules, nuclei and ZAP writers, inventory, OpenAPI operation check |
| `scripts/fuzzing/repro2http/cmd/repro2http` | `inventory`: prints the tables below |
| `scripts/fuzzing/repro2http/fixtures/` | Fixture reproducers with planted fake secrets, used by the sanitiser tests |
| `server/http/repro2http_selfcheck_test.go` | Echo-canary entries (SQLite and PostgreSQL-variant decoding): convert, replay, red proof |
| `server/middleware/repro2http_selfcheck_test.go` | Chi route-differential entry |
| `server/http/handlers/repro2http_selfcheck_test.go` | Federated-login entry (first request of the flow) |

## Inventory

Scope: every committed `testdata/fuzz/<Target>` directory (the HTTP handler, authz and
API-sequence targets among them) and the `hostile.Known` entries of the hostile
targets. A directory is **converted** when its entry decodes to one request, **HTTP-reachable,
not converted** when the target drives routes but the reproducer is not one static request,
and **not HTTP-reachable** otherwise. The classification is the ordered rule list in
`scripts/fuzzing/repro2http/inventory.go`; a corpus directory no rule matches is reported
(`TestInventory` logs it) and is classified in the PR that adds the target. The check is
report-only on purpose: a repo-wide hard failure on a new target would fail unrelated PRs
in the merge queue (guard rollout contract).

Regenerate with `go run ./scripts/fuzzing/repro2http/cmd/repro2http inventory .`.

<!-- BEGIN inventory (generated) -->
| Class | Corpus directories | Entries |
|---|---|---|
| converted | 4 | 5 |
| http-reachable, not converted | 10 | 144 |
| not HTTP-reachable | 90 | 504 |

### converted

| Corpus directory | Entries | Why |
|---|---|---|
| `server/http/handlers/testdata/fuzz/FuzzFederatedLoginHandlers` | 1 | first request of the flow (the login start); the later steps need state from its response and are not converted |
| `server/http/testdata/fuzz/FuzzHTTPPGRequestEchoCanary` | 2 | same decoding as the echo canary on the PostgreSQL variant; one request |
| `server/http/testdata/fuzz/FuzzHTTPRequestEchoCanary` | 1 | route, principal and request shape of the echo canary; one request |
| `server/middleware/testdata/fuzz/FuzzChiAuthzRouteDifferential` | 1 | method and raw path; one request against the route table |

### http-reachable, not converted

| Corpus directory | Entries | Why |
|---|---|---|
| `server/authzdiff/testdata/fuzz/FuzzAuthzDiff` | 2 | REST leg of a transport differential; the verdict depends on the grants of the principals of a fixture world, not on one request |
| `server/authzdiff/testdata/fuzz/FuzzAuthzSeq` | 2 | REST leg of a transport differential; the verdict depends on the grants of the principals of a fixture world, not on one request |
| `server/faultops/testdata/fuzz/FuzzIOFaultOperations` | 22 | the outcome depends on an injected storage or IO fault that a network client cannot cause |
| `server/faultops/testdata/fuzz/FuzzPanicDumpCanary` | 1 | the outcome depends on an injected storage or IO fault that a network client cannot cause |
| `server/faultops/testdata/fuzz/FuzzStorageFaultOperations` | 96 | the outcome depends on an injected storage or IO fault that a network client cannot cause |
| `server/http/handlers/testdata/fuzz/FuzzLoginThrottleConcurrency` | 5 | a concurrency schedule over login endpoints; one request proves nothing |
| `server/http/handlers/testdata/fuzz/FuzzMFAResetStateMachine` | 1 | an ordered sequence with clock steps on live accounts |
| `server/http/handlers/testdata/fuzz/FuzzMFAStateChangeHostile` | 1 | needs one-time codes that only the fixture can mint |
| `server/http/handlers/testdata/fuzz/FuzzSCIMUserWriteStateChange` | 1 | a state-changing sequence on fixture users with a live bearer |
| `server/http/testdata/fuzz/FuzzConcurrentOpsLinearizable` | 13 | a concurrent program of operations judged on its history, not one request |

### not HTTP-reachable (grouped by reason)

| Reason | Corpus directories | Entries |
|---|---|---|
| CLI only | 8 | 28 |
| CLI only (migration tool) | 7 | 13 |
| admin command input; no HTTP route | 1 | 9 |
| gRPC method; no REST route | 2 | 4 |
| gRPC only | 1 | 3 |
| internal function (auth cache against its model) | 1 | 7 |
| internal function or parser; the HTTP handler in front of it is covered by the request-level targets, the reproducer bytes are not a request | 62 | 426 |
| third-party library parser harness; no route of ours takes these bytes | 7 | 10 |
| tooling input; no route | 1 | 4 |

### Known entries of hostile targets

| Test files with `hostile.Known` | Known entries (`Repro:`) | Under `server/` | Class |
|---|---|---|---|
| 12 | 31 | 0 | not HTTP-reachable: hostile upstream program: the HTTP is our client talking to a fake upstream; no route of ours is driven |
<!-- END inventory -->

### The converted entries

| Reproducer (path, sha256 prefix) | Request | In `openapi.yaml` | Status class of the fixed behaviour | Replayed on |
|---|---|---|---|---|
| `server/http/testdata/fuzz/FuzzHTTPRequestEchoCanary/escaped-nul-name-secret-create`, `2efa750a8f78` | `POST /api/v1/secrets/` as admin | yes | 4xx | echo fixture (SQLite) |
| `server/http/testdata/fuzz/FuzzHTTPPGRequestEchoCanary/16f332211a1e525b`, `16f332211a1e` | `POST /api/v1/secrets/` as admin | yes | 4xx | echo fixture (SQLite), see note |
| `server/http/testdata/fuzz/FuzzHTTPPGRequestEchoCanary/172a2ea2907fe936`, `172a2ea2907f` | `POST /api/v1/folders/` as admin | yes | 4xx | echo fixture (SQLite), see note |
| `server/middleware/testdata/fuzz/FuzzChiAuthzRouteDifferential/49eedbcabfcc3695`, `49eedbcabfcc` | `POST` on a path that is a routing edge case | no (not an operation, raw or decoded and cleaned) | 4xx | route-table replica with the real PAT-restriction middleware |
| `server/http/handlers/testdata/fuzz/FuzzFederatedLoginHandlers/7934b0b9bd9235ac`, `7934b0b9bd92` | `GET /auth/saml/{}/login` (first request of the flow) | no: exempt by `server/http/openapi_exempt.d` (browser redirect flow) | 3xx | the handlers' federated fixture |

Notes. The two PostgreSQL-variant entries are built by the PostgreSQL harness's own
`pgShape`, and replayed on the SQLite fixture so the self-check needs no database server;
both are rejected in request validation, before storage, so the status class does not
depend on the backend, but this run did not execute them on PostgreSQL (no server in the
authoring sandbox); the PostgreSQL variant of the harness replays them when `KEYORIX_TEST_PG_DSN` is set. The chi entry is converted
because a real server, and any proxy in front of it, must treat that path the same way; it
is not an API operation. The federated entry converts only the login start: the later steps
of the flow need state from earlier responses.

## Conversion

The decoding of an entry (route index, principal, shape, mutation bytes) belongs to the
harness that owns it, so conversion is a test helper next to each harness, not a command:
the helper decodes with the harness's own functions, hands the request to the library, and
replays the sanitised request. The library:

1. reads the corpus entry (`ParseEntry`: `go test fuzz v1` literals, path and sha256 recorded);
2. **sanitises** (see below) and refuses what it will not convert;
3. writes `<id>.yaml` (nuclei) and `<id>.http` (ZAP raw request), `<id>` = `kx-repro-` + the
   first 12 hex digits of the entry's sha256.

The nuclei template is marked internal (`tags: internal`, `metadata.internal: true`), has one
`http.raw` request whose `Host:` is `{{Hostname}}` (the tool's own target; no host of ours is
ever written), and `matchers-condition: and` over (a) a DSL matcher on the status class of the
fixed behaviour and (b) when the reproducer has a forbidden effect, a negative word matcher on
the response for the value that must not appear. The ZAP file is the same request with CRLF line
ends and `{{host_pat}}` as the host.

### Sanitiser

Every secret-class value becomes a class marker, bound to a nuclei variable the owner
supplies (`nuclei -var token_pat=... -var key_pat=...`; `metadata.variables` lists exactly the
variables a template uses): `{{token_pat}}`, `{{key_pat}}`, `{{password_pat}}`, `{{email_pat}}`,
`{{host_pat}}`, `{{canary_pat}}`. Two layers:

- exact values the harness registers (its session tokens, its canaries, its hosts), in the raw,
  URL-escaped, JSON-escaped and base64 forms;
- shapes, for values nobody registered: bearer credentials, JWTs, PEM blocks, AWS key ids,
  `kx`-prefixed tokens, emails, URLs, sensitive header names, cookies, and the values of JSON
  and form fields named like secrets.

After replacement the output is checked again for every registered value in every form; a hit
refuses the entry (fail closed). Crash bytes that decode to secrets therefore cannot reach an
output, and the refusal reason never repeats request bytes.

### Refusals

| Rule | Reason listed |
|---|---|
| body over 8 KiB (8192 accepted, 8193 refused) | `body is N bytes, over the 8192 byte limit` |
| binary body (invalid UTF-8 or control bytes) | `body is binary` |
| target or header not printable | `request target is not a printable absolute path`, `header ... non-printable` |
| contains `{{` or `}}` (would be evaluated by the tool) | `template delimiters` |
| method outside the HTTP set | `method ... is not convertible` |
| registered secret shorter than 6 bytes | `cannot be masked safely` |
| forbidden-effect value not bound to a class | `cannot be written as a marker` |
| registered secret survives replacement | `survived replacement` |

## Self-check

Each helper converts the entries of its directory, materialises the markers again with the live
values of the run (what an owner does with `-var`), sends the request to the harness's in-process
router and asserts the status class. The expectation is pinned by the logical request (method,
pattern, principal, shape) or by the entry's sha256 prefix, never by a route index, so a route
added elsewhere does not move it. Each package also has a `...SelfCheckRed` test: a planted
regression (a router that answers 500 for everything, or 200 for everything on the chi replica)
must make the check fail.

Run: `go test ./server/http ./server/middleware ./server/http/handlers -run 'TestReproToHTTP'`.

## Generating the templates

The templates are not committed: they are derived from the reproducers and carry request bodies
derived from crash bytes. Generate them on demand into a scratch directory:

    REPRO2HTTP_OUT=$PWD/.scratch/gen go test ./server/http ./server/middleware ./server/http/handlers -run 'TestReproToHTTP\w+SelfCheck$'

`WriteArtefacts` runs `SelfProof` first (it sanitises a request with planted secrets and fails if
any survives) and writes nothing if it fails. The files are marked internal and must not be
published.

## Known limits

- The echo and PostgreSQL entries replay on SQLite (see the note above).
- The status class is the one the harness fixture's principals get (an admin and an outsider
  session). Against a deployment the owner binds a token of the same role to `token_pat`.
- Entries with an HTTP route but state or schedule dependence stay unconverted (the table above
  gives the reason per directory).
