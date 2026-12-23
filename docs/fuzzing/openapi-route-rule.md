# Rule: every HTTP route is described in the OpenAPI spec

**An API that is not described in `server/http/handlers/openapi.yaml` must not exist.**

The spec is the input of the contract tests, the stateful OpenAPI fuzzer and the
external scanners (ZAP, nuclei). A route that is missing from it is not exercised
by any of them, and a documented operation that no route serves misleads every
client generated from the spec.

## What the guard checks

`TestRouterMatchesOpenAPI` (`server/http/openapi_route_guard_test.go`) builds the
real router with `NewRouter` (the way the canary route sweep does) with every
route gate turned on (see "Routes behind a config flag" below), enumerates it
with `chi.Walk`, and compares the result with the spec:

- A route is `(METHOD, path)` with every path parameter written `{}`, so
  `/api/v1/secrets/{id}` and `/api/v1/secrets/{name}` are the same key. The
  trailing slash chi reports for a sub-router root is dropped.
- A route registered for every method (`r.Handle`, today `/metrics`) is expanded
  to the methods the spec lists for that path; if the spec lists none it is one
  `ANY <path>` route, which then needs a pending or exempt line.
- Not API routes, excluded in the test with a visible reason (logged on every run,
  and an exclusion that matches nothing fails): the embedded web UI static files
  (`/assets/*`, `/static/*`, `/fonts/*`, favicon, manifest, service worker), the
  swagger mount (every method) and `GET /openapi.yaml`. The exclusions are applied
  before a route registered for every method is expanded. The SPA fallback is a
  NotFound handler, so `chi.Walk` never reports it.
- Every router route must be a spec operation, or be listed in
  `server/http/openapi_pending.tsv` or a file in `server/http/openapi_exempt.d/`.
- Every spec operation must be a router route.
- A pending or exempt line whose route no longer exists, or is now in the spec,
  fails the test and names the line to delete.
- Every exempt line has a reason of at least 20 characters; every pending line has
  an owner session and a reason.

`TestOpenAPIOperationsAreWellFormed` asserts for every spec operation: an
`operationId`, unique across the spec; a non-empty `responses` block; an explicit
`security` statement (`security: []` for a public operation). So a stub operation
cannot satisfy the guard. Eleven public operations written before this rule have no
statement yet; they are listed in `ogImplicitSecurity` (same shrink-only rule,
`implicitSecurityMax`): add `security: []` to the operation, delete the row, lower
the constant.

## Routes behind a config flag

The guard's router is built with every config condition that guards route
registrations in `router.go` turned on, listed in `ogRouteGates`:

| Gate in `router.go` | Guard turns it on with | Probe route |
|---|---|---|
| `cfg.SCIM.Enabled` | `SCIM.Enabled = true` plus a placeholder token of at least 20 characters set in the config field | `GET /scim/v2/Users` |
| `cfg.Server.HTTP.SwaggerEnabled` | `Server.HTTP.SwaggerEnabled = true` | `GET /openapi.yaml` |

`TestRouterMatchesOpenAPI` fails if a gate is on but its probe route is missing
from the walk. `TestOpenAPIGuardEnablesEveryRouteGate` parses `router.go` and
fails on an `if` whose condition mentions `cfg` and whose branches register a route
(`Get`, `Post`, `Route`, `Mount`, `Handle`, ...) but which `ogRouteGates` does not
list, and on a row that matches no such `if`. A new gated block therefore fails
until the guard turns it on. That scan does not follow helper functions in other
files, and does not see a condition on a value copied out of `cfg` into another
variable first (neither exists today). A `KEYORIX_SCIM_TOKEN` set in the test
environment overrides the placeholder; a short one makes `NewRouter` fail, and the
test stops with that error.

## How to add a route

1. Register the route in the router.
2. In the same PR add its operation to `openapi.yaml` (operationId, responses,
   `security`), and regenerate the clients and `web/src/types/api-generated.ts` as
   for any spec change.
3. Run `go test ./server/http -run 'TestRouterMatchesOpenAPI|TestOpenAPI'`.

Do **not** add a line to `openapi_pending.tsv` for a new route. The pending list
exists only for the routes that were undocumented when the guard was introduced.

## How to add an exemption

A route may stay out of the spec only if a client or scanner cannot drive it as a
request/response API: a browser redirect or form post made by an identity provider,
a human-facing HTML page, a probe consumed by the platform. Add one new file to
`server/http/openapi_exempt.d/` (one file per route, never edit another route's
file), holding exactly one line:

    METHOD /path/with/{}/params <TAB> reason, at least 20 characters

The file name is the route with `{}` written `PARAM` and every `/` (and the space
after the method) written `__`, plus `.tsv`: `GET /auth/sso/{}/login` lives in
`GET__auth__sso__PARAM__login.tsv`. The loader rejects any other name.

"Not documented yet" is never a reason; that is what the pending list was for.
An exemption is reviewed like a code change: the PR description says why the route
cannot be in the spec.

## The ratchet

`openapi_pending.tsv` may only shrink. `pendingMax` (`PENDING_MAX`) in the test
file must equal the number of lines in the file:

- adding a line makes the count exceed the constant and fails;
- raising the constant makes the constant exceed the count and fails;
- deleting a line (the route was documented) fails until the same commit lowers
  the constant to the new count.

The same applies to `implicitSecurityMax`.

## What the guard does NOT check

- Request and response schemas, parameters, status codes and examples are **not**
  compared with handler code. The contract tests and the stateful fuzzer check
  responses against the spec for the operations this guard makes sure exist.
- Whether the `security` statement matches the middleware actually applied to the
  route is not checked, only that a statement is present.
- gRPC services and anything not served by the chi router returned by
  `NewRouter` are out of scope.
- Routes behind a build tag are not seen. Routes behind a config flag are seen
  only through `ogRouteGates` (above).
