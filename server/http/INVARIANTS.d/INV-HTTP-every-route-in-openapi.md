- **INV-HTTP-every-route-in-openapi** Every route the router registers is an
  operation in `server/http/handlers/openapi.yaml`, a line in the shrink-only
  `server/http/openapi_pending.tsv`, or a reasoned file in
  `server/http/openapi_exempt.d/`; every spec operation is a router route. Routes
  behind a config flag count too: the guard builds the router with every gate in
  `ogRouteGates` turned on. Why: the spec feeds the contract tests, the stateful
  fuzzer and the scanners, so an undocumented route is untested by all of them
  (rule decided 2026-12-19, `docs/fuzzing/openapi-route-rule.md`). Guard:
  `server/http/openapi_route_guard_test.go` (`TestRouterMatchesOpenAPI`;
  `TestOpenAPIGuardEnablesEveryRouteGate` fails on a route-registering `if cfg...`
  block in router.go the guard does not turn on; `TestOpenAPIPendingRatchet`).
  Not covered: schemas, parameters and status codes, and whether the spec's
  `security` statement matches the middleware applied.
