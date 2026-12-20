### Testing

- **Router and OpenAPI spec must agree.** A new guard test, `TestRouterMatchesOpenAPI` (`server/http`), compares every route the real router registers with the operations in `server/http/handlers/openapi.yaml`. A route with no spec operation fails the test unless it is listed in a file in `openapi_exempt.d/` (permanent, one file per route, with a reason) or `openapi_pending.tsv` (a shrink-only list of routes still to be documented). Rule and how to add a route or an exemption: `docs/fuzzing/openapi-route-rule.md`.
