- **INV-KSYNC-gone-only-on-server-reason** A fetch is `ErrUpstreamGone` ("the secret is
  gone", which prunes the synced copy under `pruneOnRevoke`) ONLY when the by-name lookup
  (`GET /api/v1/secrets/by-name`) or the value read (`GET /api/v1/secrets/{id}`) answers
  HTTP 404 with a JSON body whose `details.reason == "secret_not_found"`, the stable marker
  the Keyorix server attaches to the 404 for a secret that does not exist (the handlers'
  `sendSecretNotFound` and, for global holders, the by-id and by-ref scope gates). The
  reason is read in one place (`serverReason` / `goneReasons`). Nothing else is gone, and
  each of these is a plain error that says nothing was removed and what to check, with the
  body never echoed: any other 404 (no JSON, another shape, another reason, a body past
  the read cap); a 403 of any body, including a forged reason (no server 403 proves a
  revocation: ADR-133 amendment 2026-12-21, #5593); and every answer of the environment
  list (`/api/v1/projects/{id}/environments`): its 404, a 2xx list without the
  environment, and a 2xx answer that is not strictly `data.environments` of entries with
  a non-zero ID and a name (#5592, #5596). Fail-safe: an old server, a proxy or a wrong
  URL never causes pruning. Does NOT cover: a server or proxy that forges the reason on a
  secret route, the operator (its own invariant). Why: ADR-133 amendments 2026-12-12 and
  2026-12-21. Guard: `TestFetcher_404IsGoneOnlyWithServerReason`,
  `TestReconcile_RouterNotFoundDoesNotPrune_ReasonDoes`,
  `TestReconcile_EnvironmentListNeverPrunes`, `TestReconcile_ForbiddenNeverPrunes`,
  `TestReconcile_GoneSignalControls` (`internal/k8ssync`), the hostile oracle
  `O5/gone-without-server-reason` (`FuzzKeyorixFetcherHostileServer`), server half
  `TestSecretNotFound404CarriesReason` (`server/http/handlers`),
  `TestScopedSecretIDNotFoundCarriesReason` (`server/middleware`) and
  `TestRouterNotFoundCarriesNoReason` (`server/http`).
