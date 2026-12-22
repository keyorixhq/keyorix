# ADR-133: k8s-sync resolves a secret's id with one by-name request, not a list walk

**Status:** Proposed (2026-12-12). The owner reviews and merges.
**Date:** 2026-12-12
**Related:** ADR-059 (secret value by reference), ADR-030 (machine tokens), KFZ-2026-171 / fuzz-corpus#176 (duplicate name, commit a604d6191), `internal/k8ssync/INVARIANTS.d/`.

## Context

- `KeyorixFetcher.resolveID` (`internal/k8ssync/keyorix_fetcher.go`) found a secret's id by listing the environment: `GET /api/v1/secrets?project_id&environment_id&page_size=100&page=N`, page after page, up to `maxSecretListPages` = 1000.
  - It read every page even after the name matched, because a name listed twice is refused (commit a604d6191).
  - The resolved id was not cached, so every mapping of every sync cycle repeated the walk.
  - Then one `GET /api/v1/secrets/{id}?include_value=true` read the value. Environment ids are cached for 10 minutes.
- The hostile-server fuzz target `FuzzKeyorixFetcherHostileServer` (`RequestCeiling: 64`) found, on 2026-12-12, the input `e1ae25bf8a95148c` (no KFZ id yet): oracle O8 `1001 backend requests for one call (ceiling 64)`. The input is not in the repo's corpus.
- A local probe (fake server, about 10 MiB pages, a huge `total_pages` claim), extrapolated from 25 pages to 1000, measured per call: about 80-90 GiB allocated, about 9 GiB received, about 2-2.5 minutes of CPU, peak heap about 80 MiB (not cumulative) against the Helm chart's 128Mi limit. By code the worst case is 1000 pages x 30 s per-request timeout, with no per-call budget. This is a resource and time amplification hole, not a leak.
- The server already has `GET /api/v1/secrets/by-name?name&project_id&environment_id` (`getSecretByName`, `GetSecretByName` in `server/http/handlers/secrets_crud.go`, route in `server/http/router.go`). The fetcher did not use it.

## Decision

`resolveID` makes ONE request, `GET /api/v1/secrets/by-name`, after the (cached) environment resolve. A fetch is then at most 3 requests (environments, by-name, value), 2 once the environment id is cached. The page loop and `maxSecretListPages` are removed. Choices taken where the design left one open:

- **No cache of the resolved id.** It would be a staleness risk (a secret deleted and recreated under the same name gets a new id) and the constant request count makes it unnecessary.
- **Response bound unchanged** (`maxResponseBodyBytes`, 10 MiB). A tighter number would need a per-call parameter on `getJSON`, and the answer is one metadata node whose size has no server-side limit I could cite (description and metadata are free text). The volume per call is bounded by three capped bodies.
- **Exact name comparison.** The answer must carry the requested name byte for byte, the fetcher's project and the resolved environment, and a non-zero id; otherwise a plain error (never `ErrUpstreamGone`), as the list path did for a scope the server contradicted.
- **Status mapping** (`getJSON`): 403 is `ErrUpstreamGone` (the list path mapped a 403 on the list the same way); a 404 is `ErrUpstreamGone` only with the server's `details.reason` (see "Amendment: a 404 is gone only with the server's reason" below, which replaces the first version of this bullet, where every 404 was gone); 409 SecretExpired/SecretSuspended keep their sentinels, 401 is `ErrUnauthorized`, 5xx is `ErrServerError`.
- **No fallback to the list** when the route is absent (see (d) below): agent and server must come from the same release; a server that does not know the route is reported as such and nothing is removed (amendment below).

## Go/no-go evidence (owner condition: only if it does not break work with external systems and is more efficient)

(a) **Semantics: by-name sees what the list sees, with these differences.**
- Uniqueness: partial unique index `uniq_secret_nodes_project_env_name_active` on `secret_nodes (project_id, environment_id, name) WHERE deleted_at IS NULL` (`internal/storage/factory.go`, `ensureSecretNodeNameIndex`, line 1408). Soft-deleted secrets (`models.SecretNode.DeletedAt gorm.DeletedAt`) are excluded by gorm from `First` in `LocalStorage.GetSecretByName` (`internal/storage/store/local_secrets.go:887`) as from the list.
- Name matching: by-name trims the query name (`strings.TrimSpace`, `secrets_crud.go:466`) and NFC-normalises it (`identity.NewAddressName`, `local_secrets.go:888`); the comparison is otherwise exact and case-sensitive. The list path compared the stored name byte for byte. A ref whose name the server rewrites therefore resolved to "gone" before and is refused with a plain error now (the fetcher requires the answered name to equal the requested one). Stored names are written NFC-normalised, so no secret the list path found is lost.
- Expired: `core.GetSecretByName` ends in `unexpiredSecret` (`internal/core/secrets.go:429`), so by-name answers 409 `SecretExpired` (including the clear-synced-copies marker) via `sendSecretReadRefusal`. The fetcher maps it as before (`secretStateRefusal`): `ErrSourceExpired`, never `ErrUpstreamGone`. Before, the same 409 came from the value read.
- Suspended: by-name answers 200 (no suspension check); the value read then answers 409 `SecretSuspended` as before. Access-schedule and max-reads refusals stay on the value read.
- Folders and secrets share the name space; list and by-name both return either. The value read decides.
- Not verified: the list route's own treatment of nodes that are not secrets (`is_secret=false`) for a machine token.

(b) **Permission.** Both routes need `secrets.read`, scoped: by-name `RequireScopedPermission(permSecretsRead, ScopeFromQuery)` (`router.go:747`), list `AuthorizePrincipal(..., permSecretsRead, Scope{project, environment})` in the handler for a machine token (`secrets_list.go:167-176`). Same permission, same project/environment scope. The chart and `docs/k8s-sync.md` tell the operator to use a machine-identity token of the project (`deploy/helm/keyorix-k8s-sync/README.md`), a machine principal in both handlers. No separate rate limit, schedule or approval applies to by-name: a search of non-test `server/` and `internal/` for the route turned up only the router, handler, OpenAPI entry, authzdiff matrix row and a log-redaction note. By-name for a machine runs `GetSecretByName` without a schedule check, so it is not stricter than the list.

(c) **Audit effect.** By-name writes one `secret.metadata_read` event per lookup (`LogSecretMetadataRead`, `secrets_crud.go:520-530`, asynchronous, a failure is logged and never fails the request). The list wrote none; the value read already writes `secret.read`. Delta: **+1 audit event per mapping per sync cycle** (before: 1, after: 2). It is a plain append, no new lock or chain mode; at 1,000 mappings and a 60 s cycle that is 1,000 more rows per cycle, a rate this change makes visible in capacity planning (see consequences).

(d) **Compatibility.** The route was registered by commit 1f58cd0a5 (2026-07-05). Neither the chart nor `docs/k8s-sync.md` states how agent and server releases relate; the chart's `appVersion` follows the server release. A server without the route sends either the router's JSON 404 `{"error":"NotFound","message":"not found"}` or (before the JSON router 404) a text 404, while a missing secret sends `{"error":"NotFound","message":"Secret not found"}`: the two differ only by a message string, which is not a contract. As first written, this ADR therefore built no fallback and documented a minimum server version, and left the agent reading both 404s as "gone". That left a hole (a newer agent against a server without the route pruned live secrets); the amendment below closes it and the version statement is dropped: the owner has no customers, supports no older server and wants no version checks. Not verified: whether the k8s-sync agent shipped before the route existed.

(e) **Other consumers.** `git grep` finds `NewKeyorixFetcher` only in `cmd/keyorix-k8s-sync/main.go` and this package's tests. The operator (`operator/`) has its own client, untouched. All fakes that stubbed the list route in `internal/k8ssync` were migrated (a test shim, `byname_shim_test.go`, serves the old list descriptions as by-name answers); `scripts/` and `docs/` reference the removed test names only in the closure ledger (updated) and fuzz target comments (updated).

## Measured effect (fake server, lazily generated pages; bodies are minimal list items of about 70 bytes, a real list item is larger, so the old numbers are a lower bound)

| Secrets in the environment | Requests per call, old (first / warm) | Bytes received, old (first) | Requests per call, new (first / warm) | Bytes received, new (first) |
|---|---|---|---|---|
| 100 | 3 / 2 | 6,464 | 3 / 2 | 223 |
| 5,000 | 52 / 51 | 335,360 | 3 / 2 | 225 |
| 100,000 | 1,002 / 1,001 | 6,929,816 | 3 / 2 | 229 |

A server claiming millions of list pages: 1,001 requests before, then an error (the cap; by code, the test failure line shows the error), 3 now (the list route is not called).

## Consequences

- The cost of one call no longer depends on the number of secrets in the environment or on anything the server claims.
- The agent needs a server that has the by-name route and sends the 404 reason (same release). Against any other server every lookup fails with a plain error and the synced copy is retained (amendment below). In the first version of this ADR that case could prune; it no longer can.
- One more `secret.metadata_read` audit event per mapping per cycle.
- Uniqueness is the server's guarantee now. The fetcher no longer reads a second entry that could contradict it; the INV-KSYNC-secret-name-unique-fail-closed text says so.
- `RequestCeiling` of the hostile harness: 64 -> 3. RULES.md O8 text is tightened by the same change (a ceiling may be tightened, not relaxed).

## Alternatives considered

1. **Lower `maxSecretListPages`.** Keeps the amplification (any cap above a few pages still costs hundreds of requests per call, per mapping, per cycle) and needs a size guess for real environments. Rejected as the fix; fallback if the by-name route is refused.
2. **A total per-call byte and time budget on the list walk.** Bounds the damage, not the waste: the honest case still reads the whole environment every cycle. Could be added on top; not needed now.
3. **Cache the resolved id between cycles.** Staleness risk (delete and recreate gives a new id; the old id's value read then 404s into `ErrUpstreamGone` and a wipe), an invalidation rule to design, and it does not help the first call after a restart.
4. **`GET /api/v1/secrets/value?ref=project/environment/name`** (one request for lookup and value). See the report-only analysis below.

## Report-only: replacing by-name and the value read with `/secrets/value?ref=`

- It would make a call 1 request instead of 2 (once the environment resolve is gone or cached), and its audit footprint would be only the value read's `secret.read` row, so it also removes the +1 audit event above.
- What it returns: `data: {secret, value}` with the `Secret` node (`openapi.yaml` getSecretValueByRef), which carries `id`, `project_id`, `environment_id` and `expiration`, so the expiry warnings in `source_state.go` and the scope check survive.
- What it needs: a project NAME (the ref is `project/environment/name`), while the agent is configured with a numeric `project_id`. That means a config or an extra request, and the server resolves names through `ListProjects` on every call (`core.ResolveSecretRef`), which is heavier per request than an id lookup and reintroduces name reuse after a soft delete (the handler documents the TOCTOU it closes only within one request). A name containing `/` may be ambiguous in the ref: not verified.
- Recommendation: a separate follow-up, not part of this change; this ADR takes the smaller step that keeps the id-based scoping the fetcher checks today.

## What this does NOT verify

- Real operator RSS, CPU and latency in a cluster: nothing was run against a real server or a cluster. The old-path numbers in Context come from a local fake server and an extrapolation from 25 to 1000 pages; the table comes from a counting fake server.
- The server side was read, not run: the by-name 404/409 behaviour, the audit event and the permission gate are cited from code, not exercised end to end here.
- That no deployed agent talks to a server that lacks the by-name route.
- That 3 requests per call at 10 MiB each (30 MiB) is an acceptable worst-case volume; no per-call byte or time budget was added.
- That the fuzz target no longer finds anything: only the seed corpus and short runs were executed.

## Amendment (2026-12-12): a 404 is gone only with the server's reason

**Problem.** `getJSON` mapped every HTTP 404 to `ErrUpstreamGone`, and the engine's reading of `ErrUpstreamGone` is "definitively gone or revoked": with `pruneOnRevoke` (the default) the key is dropped from the target Secret, and the Secret is removed when no key is left. The mass-revocation breaker trips only when more than one target is revoked and they are more than 20% of all targets (`massRevocationTripped`), so an install with one target has no protection. After the by-name change the agent calls a route an older server does not have: the router answers a generic 404 (`writeJSONNotFound`: error `NotFound`, message `not found`) whose only difference from "no such secret" (error `NotFound`, message `Secret not found`) is the message text. The same holds for any 404 from a reverse proxy, an ingress or a wrong base URL path. A newer agent against such a server would prune live secrets.

**Decision.**
- Server: the 404 that means "this secret does not exist (for you)" on `GET /api/v1/secrets/by-name` and `GET /api/v1/secrets/{id}` (`SecretHandler.GetSecretByName`, `GetSecret`, through `sendSecretNotFound`) additionally carries `details: {"reason": "secret_not_found"}`. Additive: `error`, `message` and `code` keep their values. OpenAPI: response `SecretNotFound` on both routes. The router's 404 and every other 404 carry no reason.
- Agent: `getJSON` returns `ErrUpstreamGone` for a 404 only if the body (read through the same bounded reader as `secretStateRefusal`) is a JSON object whose `details.reason` is exactly `secret_not_found`. Any other 404 returns a plain error, never printed with the body, saying the server did not recognise the request, that nothing was removed, and that agent and server must come from the same release. 403 is unchanged.
- Environment resolution needs no reason: a missing environment is decided by its absence from the (200) environment list, not by a 404.
- Compatibility was broken on purpose (owner decision 2026-12-12: no customers yet, "do it right"), but fail-safe: a server without the reason (an older one, or the router's 404) never causes pruning.

**Consequences.**
- A server that does not send the reason makes every 404 a plain error. A secret that was really deleted on such a server is therefore no longer pruned from the cluster (the key stays until the server is upgraded or the mapping is removed), and a lookup of a secret that is missing, or of a route the server does not have, fails on every pass with the same plain error: that is how an unsupported server shows up. The target is counted failed, not revoked.
- The environment list route (`/api/v1/projects/{id}/environments`) answers 404 without the reason when the project is gone: that is now a plain failure, not a prune. Before, it was "gone".
- A human token with a global grant that asks for an absent id gets the scope middleware's 404 `Resource not found` (no reason). The agent uses a machine token, which cannot hold the global grant; it would get 403 for such an id.

**What this does NOT cover.** The 403 mapping (a 403 is still "gone", also from a proxy or a stale grant): not changed here, a separate decision. A proxy or middlebox that rewrites a 404 body to add the reason, or forges one: out of scope, the agent trusts the server's body as it trusts its values. A server that adds the reason to a wrong 404: the invariant test of the server (`TestSecretNotFound404CarriesReason`) covers only the two routes' missing-secret paths, not that no other 404 path of those handlers can claim it; the reason is attached at one helper (`sendSecretNotFound`) that is called only from the two not-found branches. Not verified: end to end against a running server; both halves are tested separately with fakes and handler tests.

## Amendment (2026-12-21): no 403 and no environment-list answer is gone

Supersedes the 403 line of "Status mapping" above and the environment-list notes of the 2026-12-12 amendment (#5592, #5593, #5595, #5596). Owner policy (2026-10-13): a fetch error never touches the k8s Secret.

**Inventory: every 403 a machine token can get on the three routes the agent calls** (environment list, by-name, value read by id), `origin/main` 2f41e62d6:

| Source | Condition | Proves a revocation? |
| --- | --- | --- |
| `tokenNetworkAllowed` (`auth.go`) | token used outside its allowed networks | No: network now |
| `requireUserAndCore` | core service missing | No: server fault |
| `RequireScopedPermission` (list, by-name) | `AuthorizePrincipal` false or a non-transient authorize error | No: never granted, removed, wrong project or environment scope all look the same |
| `RequireScopedSecretPermission` (by id) | secret absent and caller not a global holder (anti-enumeration) | No: the secret may never have existed |
| same | storage read fault, caller not a global holder | No: storage fault |
| same | authorize false or error | No: as above |
| `GetSecret` / `isPermissionRefusal` | machine fallback mismatch, `core.ErrPermissionDenied` | No: denied now |
| `sendSecretReadRefusal` | `SecretAccessOutsideSchedule`, `SecretMaxReadsExhausted` | No: time or budget (already plain) |
| Proxy, ingress, WAF | anything | No: not the server |

Not on these routes for a machine token: MFA and account-setup gates (interactive sessions only), CSRF (cookie sessions, non-GET), restricted-PAT write gate (writes), share elevation (users). A revoked, suspended or disabled token answers 401, already never gone. Suspended and expired secrets answer 409, unchanged.

**Decision.**
- Agent: a 403 is never `ErrUpstreamGone`, whatever its body; the reason helper (`serverReason` / `goneReasons`) has no 403 entry. No row above proves a revocation, so the server emits no `access_revoked` reason.
- Agent: the environment list is never gone. A 404 on it (any body), a 2xx list without the configured environment, and an answer that is not strictly a list (`data.environments` an array of entries with a non-zero id and a name) are plain errors that say nothing was removed and what to check.
- Server: the by-id scope gate's 404 for a missing secret also carries `details.reason: secret_not_found`. That 404 reaches only global holders, as before; every other caller keeps the same 403 for a missing and a denied secret, so it adds no existence signal. (A machine token cannot hold the global grant, so the agent still sees the handler's 404 or the gate's 403; the change makes every missing-secret 404 on the secret routes say so.)

**Consequences.** The only answer that removes a synced copy is a 404 with `secret_not_found` on by-name or the value read. Revoking an agent's grant no longer clears the cluster copy: delete the secret in Keyorix, or remove the mapping (with `cleanup`). Non-blocking owner ask K8SSYNC-GONE-1-403 (recommendation: keep the copy).

**Does NOT cover.** A server that forges `secret_not_found` (trusted like its values), the operator (`operator/internal/keyorix/client.go` still maps 403 to `ErrSecretGone`; follow-up), end to end against a live cluster.
