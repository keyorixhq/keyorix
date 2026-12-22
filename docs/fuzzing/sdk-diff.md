# Cross-SDK differential

One operation sequence, generated from the OpenAPI document, is executed through
the Go, Node, Python and Java SDKs and through raw HTTP. The request each client
puts on the wire, the outcome it reports, the final server state and the audit
entries are compared.

Code: `scripts/fuzzing/sdkdiff` (generator, normaliser, comparator, legs, fuzz
target, stubs). It complements `scripts/e2e/sdkdiff`, which drives the SDKs'
read paths and hostile-server behaviour through a recording proxy; this one
drives the **mutating** flows (create, version, rotate, delete, restore, token
and membership lifecycles) against a real in-process server.

## What exists

The SDKs live in `keyorixhq/keyorix-sdks` (read-only for this tool). All four
cover the same part of the API: secrets (read, create, update, delete, list,
deleted list, by-reference read), projects (list, create) and environments
(list). None of them has rotate, rollback, restore, versions, personal access
tokens or project membership. Those operations are **raw-only**: in an SDK leg
the harness executes them through the raw client and records the step as
*delegated*, so the flows stay valid and the state and audit comparison still
covers them.

The table is generated from `Coverage` in `scripts/fuzzing/sdkdiff/coverage.go`
(`SDKDIFF_UPDATE_DOC=1 go test ./scripts/fuzzing/sdkdiff -run TestDocTable`
rewrites it; the test fails when it is stale). When a keyorix-sdks checkout is
present, `TestCoverageMatchesSDKSources` checks each cell against the SDK's own
source: a named method must exist and an `absent` cell must match no public
method. Operations of the OpenAPI document that no flow and no SDK touches are
not listed.

<!-- sdkdiff:coverage:begin -->
| operationId | Go | Node | Python | Java | notes |
|---|---|---|---|---|---|
| `healthCheck` | `Health` | `health` | `health` | `health` |  |
| `listProjects` | `ListProjects` | `listProjects` | `list_projects` | `listProjects` |  |
| `createProject` | `CreateProject` | `createProject` | `create_project` | `createProject` |  |
| `listEnvironments` | `ListEnvironments` | `listEnvironments` | `list_environments` | `listEnvironments` |  |
| `listSecrets` | `ListSecretsScoped` | `listSecretsScoped` | `list_secrets_scoped` | `listSecretsScoped` | differently named: the SDKs also have ListSecrets(env), which lists by environment name |
| `listDeletedSecrets` | `ListDeletedSecrets` | `listDeletedSecrets` | `list_deleted_secrets` | `listDeletedSecrets` |  |
| `createSecret` | `CreateSecret` | `createSecret` | `create_secret` | `createSecret` |  |
| `getSecret` | `GetSecretScoped` | `getSecretScoped` | `get_secret_scoped` | `getSecretScoped` | differently named: by name and scope; the SDKs also have GetSecret(id) and GetSecretIn(project, name) |
| `getSecretValueByRef` | `GetSecretByRef` | `getSecretByRef` | `get_secret_by_ref` | `getSecretByRef` |  |
| `updateSecret` | `UpdateSecret` | `updateSecret` | `update_secret` | `updateSecret` | by name; <name>ById takes the id |
| `deleteSecret` | `DeleteSecret` | `deleteSecret` | `delete_secret` | `deleteSecret` | by name; <name>ById takes the id |
| `restoreSecret` | absent | absent | absent | absent | raw only: every leg runs it through the raw client |
| `rotateSecret` | absent | absent | absent | absent | raw only: every leg runs it through the raw client |
| `rollbackSecret` | absent | absent | absent | absent | raw only: every leg runs it through the raw client |
| `createPAT` | absent | absent | absent | absent | raw only: every leg runs it through the raw client |
| `revokePAT` | absent | absent | absent | absent | raw only: every leg runs it through the raw client |
| `addProjectMember` | absent | absent | absent | absent | raw only: every leg runs it through the raw client |
| `listProjectMembers` | absent | absent | absent | absent | raw only: every leg runs it through the raw client |
| `removeProjectMember` | absent | absent | absent | absent | raw only: every leg runs it through the raw client |
<!-- sdkdiff:coverage:end -->

"differently named" cells are the ones with a note: the SDKs address secrets by
name and scope, the document by id, so one SDK method wraps several requests.

## How each SDK serialises a request

Read from the sources of the checkout the survey ran against. Only the rows
about create, update, delete and the name lookup are exercised by the legs (and
so compared on every run); the remaining rows (deleted list, `Accept`, error
mapping for codes the flows do not provoke) are reading notes, not checked
claims.

| aspect | Go | Node | Python | Java |
|---|---|---|---|---|
| create body fields | `name, value, project_id, environment_id, type, [description]` | same | same | same |
| `type` default | `"generic"` | `"generic"` | `"generic"` | `"generic"` (4-argument overload and empty string) |
| empty `description` | omitted | omitted | omitted | omitted (null or empty) |
| empty `value` / `name` | sent as `""` | sent as `""` | sent as `""` | sent as `""` |
| update body | `{value}` | `{value}` | `{value}` | `{value}` |
| ids in paths | resolved from names with lookups, then `/secrets/{id}` | same | same | same (ids cached per client) |
| name lookup | list request, paged at `page_size=100`, matched by name | same | same | same |
| deleted list | `/projects/{id}/secrets/deleted?limit=500` | same | same | same |
| `Accept` header | none | `*/*` (runtime default) | none | none |
| error mapping | 401 auth, 403 forbidden, 404 not found, 409 with a known code unavailable, other `APIError` | same | same | same, 409 otherwise a plain `KeyorixException` |
| client-side refusal | name not found in scope (`SecretNotFound`) before any request | same | same | same |

Consequences for the comparison:

* An SDK sends **extra lookup requests** (projects, environments, secrets list)
  that the raw leg does not. Only non-GET requests are compared in full; of the
  GET requests only the last one that targets the operation's own path (the
  intent request) is compared, and only its `include_value`, `project_id` and
  `environment_id` query (paging is dropped).
* An SDK that cannot find the secret by name sends no mutating request where
  raw sends one to the (unknown) id. When the outcome class is the same
  non-success class, this is not a difference; the server's record of the
  refused attempt is dropped from the audit comparison for that sequence.
* `Accept: */*` is equal to no `Accept`.

## The sequence generator

`Generate` builds a sequence from `Params`; `FromBytes` maps fuzz bytes onto
`Params`. Every step names an `operationId` that must exist in
`server/http/handlers/openapi.yaml`, and every request-body field must be a
documented property with the required ones present (`TestSequencesMatchOpenAPI`).
Steps refer to earlier results symbolically (`s1`, `t1`, `m1`, `$env`,
`$project`, `$member`); the leg that runs a step binds them.

Flows: secret lifecycle (create, update x0-2, read, rotate, rollback, delete,
re-read, restore, read), token lifecycle (create, use, revoke, use, revoke
again) and membership (add, list, add again, remove, remove again).

Value pools (`NamePool`, `ValuePool`, `DescPool`, `RolePool`, `ScopePool`) hold
the shapes a serialiser could treat differently: empty and boundary-length
strings (255/256 name, 1024/1025 description), quoting and backslashes, control
characters, multi-byte text, path- and query-significant names (`a/b`, `a?b=c`,
`%41`, `../up`), JSON-looking values, and two project/environment scopes. The
role pool holds two seeded project roles (`project_viewer`, `project_admin`) the
server grants, and two it refuses; `TestFlowsActuallySucceed` fails if a flow's
valid case stops reaching its goal.

## Legs

| leg | how it runs | when |
|---|---|---|
| raw | the OpenAPI-described request, sent by the harness | always |
| go | `stubs/go/main.go.txt`, built in a temporary directory as its own module whose `replace` names the SDK checkout (no `go.mod` is tracked in this repository), one subprocess call per step | `go` and a checkout present |
| node | `node stubs/node/stub.js` | `node` and a checkout present |
| python | `python3 -I stubs/python/stub.py` | `python3` and a checkout present |
| java | `javac` compiles `stubs/java/Stub.java.txt` (copied to a temporary `Stub.java`) against the SDK sources, `java` runs it | `java` with a working runtime, `javac` and a checkout present |

Each stub reads one JSON object on stdin and writes one on stdout (`op`,
`server`, `token`, project/environment/name/value/description in; `status`,
`class`, `http_status`, `native`, `id`, `value_sha`, `count` out). A stub calls
the SDK and prints nothing from the request: no token, no value (values are
reported as a short hash). The harness scrubs the token from anything it quotes
from a stub's stderr.

Each leg runs in its **own fresh in-process world** (real router, middleware,
handlers, core, crypto and SQLite), so ids and state start the same. A leg that
is not runnable is skipped with the reason; the survey report lists the skipped
legs. Probes: `LookPath` plus a version call for the runtimes, then the
presence of the SDK file the stub needs. The checkout is found through
`SDKDIFF_SDKS_DIR` only (a sibling clone is not picked up, so a plain
`go test ./...` never builds or runs SDK code by accident).

**Deviation from "in-process Go SDK".** The Go SDK lives in another module and
repository, so the Go leg is a subprocess stub like the other three rather than
a call inside the test binary. The server stays in-process.

## What is compared

Per step: the non-GET requests the client sent (method, path with ids masked,
sorted query, canonical body JSON with `*_id` numbers masked, allow-listed
headers `Content-Type` and `Accept`, and the scheme of `Authorization` only), the
intent request, its status and outcome class (`ok`, `auth`, `forbidden`,
`not_found`, `conflict`, `validation`, `other`) and the response shape after
masks (keys and JSON types). After the sequence: the final state (secrets with
their versions, soft-deleted flag and a hash of the value; personal access
tokens; the member's roles) and the audit entries (event type, success, whether
a secret is attached, actor type; ids and times excluded).

What the client handed back: for `getSecret` a hash of the value, for
`listSecrets` the number of secrets. The raw leg reads them from the response;
an SDK leg reports what the SDK decoded (`value_sha`, `count` in the stub
reply). A difference is `SDK-DIVERGES`, kind `read-result`.

Not compared: `User-Agent`, `Content-Length`, `Accept-Encoding`, timestamps,
ids, response bodies beyond their shape.

| class | meaning |
|---|---|
| `SDK-DIVERGES` | same intent, different request on the wire or different outcome mapping |
| `SERVER-DIVERGES` | identical requests, different status, shape, state or audit |
| `ARTEFACT` | harness noise: also seen between the raw leg and a second raw run (the control) |

The raw leg is run twice per sequence. `TestRawLegIsRepeatable` fails if two
fresh raw runs differ after the masks, which would make every later comparison
noise.

## Running it

```
go test ./scripts/fuzzing/sdkdiff                       # generator, unit tests, red proof, fuzz seeds
SDKDIFF_SDKS_DIR=<keyorix-sdks clone> go test ./scripts/fuzzing/sdkdiff
SDKDIFF_SURVEY=1 SDKDIFF_REPORT=<absolute file> go test ./scripts/fuzzing/sdkdiff -run TestSurvey -timeout 30m   # whole grid, full detail of any difference
go test ./scripts/fuzzing/sdkdiff -run xxx -fuzz FuzzSequence -fuzztime 10m
```

`TestSurvey` is opt-in (`SDKDIFF_SURVEY=1`, minutes per run) and never fails on a difference; it logs counts, and with
`SDKDIFF_REPORT` writes the detail to a file. `FuzzSequence` fails on any
`SDK-DIVERGES` or `SERVER-DIVERGES`, and on any difference between the raw leg
and its own control (the raw leg run twice must agree). Without an SDK checkout
that determinism check is all it asserts.

## Proof that the comparator can fail

`TestPlantedFieldRenameIsReported` copies the Go SDK's sources to a temporary
directory, renames the `environment_id` JSON tag in the copy, builds the stub
against the copy and requires an `SDK-DIVERGES` finding on the create request
that names `environment_id`; the unmodified copy must produce none. The test
skips with a message when no checkout is present.

`TestPlantedDroppedScopeIsReported` does the same for the read side: it makes
the copy's `ListSecretsScoped` send `dropped_env=` instead of `environment_id=`
and requires an `SDK-DIVERGES` finding on the list step.

## Known limits

* Only the operations the SDKs have go through an SDK; the rest is compared
  through delegation, which checks the server's determinism across legs but not
  an SDK's serialisation.
* Name-based SDK calls after a rejected create are refusals before the wire
  (see above); the id-based variants (`updateSecretById`, `deleteSecretById`,
  `getSecret(id)`) are not driven.
* Hostile servers and transport errors are `scripts/e2e/sdkdiff`'s subject.
