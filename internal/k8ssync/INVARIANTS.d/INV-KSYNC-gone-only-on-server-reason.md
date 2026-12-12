- **INV-KSYNC-gone-only-on-server-reason** An HTTP 404 is `ErrUpstreamGone` ("the secret
  is gone", which prunes the synced copy under `pruneOnRevoke`) ONLY when the 404's JSON
  body carries `details.reason == "secret_not_found"`, the stable marker the Keyorix server
  attaches to the 404 for a secret that does not exist (`GET /api/v1/secrets/by-name`,
  `GET /api/v1/secrets/{id}`). The status code alone, the `error` label and the message
  text are never enough: the router's generic 404, an older server without the route, a
  reverse proxy, an ingress or a wrong base URL path all answer 404 too. Every other 404
  (no JSON, another shape, another or non-string reason, a body past the read cap) is a
  plain non-gone error whose text says the server did not recognise the request and that
  agent and server must come from the same release; the body is never echoed. Fail-safe:
  an old server never causes pruning. Does NOT cover: 403 (still gone), a proxy that
  forges or rewrites the reason, a server that adds the reason to a wrong 404, the
  environment list route (its 404 has no reason: plain failure). Why: ADR-133 amendment,
  `notFoundError` (`keyorix_fetcher.go`). Guard: `TestFetcher_404IsGoneOnlyWithServerReason`,
  `TestReconcile_RouterNotFoundDoesNotPrune_ReasonDoes` (`internal/k8ssync`), the hostile
  oracle `O5/gone-without-server-reason` (`FuzzKeyorixFetcherHostileServer`), server half
  `TestSecretNotFound404CarriesReason` (`server/http/handlers`) and
  `TestRouterNotFoundCarriesNoReason` (`server/http`).
