- **INV-KOP-gone-only-on-server-reason** An HTTP 404 from `GET /api/v1/secrets/value?ref=`
  is `ErrSecretGone` ("the secret is gone", which wipes the target Secret under
  `prunePolicy: Delete`) ONLY when the 404's JSON body carries
  `details.reason == "secret_not_found"`, the stable marker the Keyorix server attaches to
  the by-ref 404 for a secret that does not exist. The status code alone, the `error` label
  and the message text are never enough: the router's generic 404, an older server, a
  reverse proxy, an ingress or a wrong `keyorixURL` path all answer 404 too. Every other 404
  (no JSON, another shape, another or non-string reason, a body past the read cap) is a
  plain error, neither `ErrSecretGone` nor `ErrUnauthorized`, whose text says the server did
  not recognise the request and that operator and server must come from the same release;
  the body is never echoed. The controller keeps the target Secret, sets `SyncError` and
  retries with backoff. Fail-safe: an old server never causes a wipe. Does NOT cover: 403
  (still gone, including a WAF or proxy 403; see `docs/operator/known-limitations.md`), a proxy that forges the
  reason, a server that adds the reason to a wrong 404. Why: `notFoundError`
  (`operator/internal/keyorix/client.go`). Guard: `TestClient_404IsGoneOnlyWithServerReason`
  (`operator/internal/keyorix`), `TestReconcile_PlainNotFoundKeepsTarget_ReasonWipes`
  (`operator/internal/controller`), server half `TestScopedSecretRefNotFoundCarriesReason`
  (`server/middleware`) and `TestRouterNotFoundCarriesNoReason` (`server/http`).
