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
  retries with backoff. Fail-safe: an old server never causes a wipe. An HTTP 403 is NEVER
  `ErrSecretGone` (nor `ErrUnauthorized`), whatever its body says, including a forged
  `secret_not_found` or "revoked" reason: a 403 without a secret-state code (schedule,
  max-reads, suspended, expired, which keep their own handling) is `ErrAccessDenied`, the
  controller leaves the target Secret byte for byte as it was under any `prunePolicy`, sets
  `Ready=False` reason `KeyorixAccessDenied` (one Warning Event per entry) and retries with
  backoff (#5977, decision K8SSYNC-GONE-1-403: removing a grant does not clear the copy). In
  the mass-revocation breaker a peer's 403 counts as a refusal, which can only withhold a
  wipe. Does NOT cover: a proxy that forges the reason on a 404, a server that adds the
  reason to a wrong 404. Why: `notFoundError` and the 403 case of `FetchValue`
  (`operator/internal/keyorix/client.go`), the `ErrAccessDenied` case of `Reconcile`.
  Guard: `TestClient_404IsGoneOnlyWithServerReason`, `TestClient_Forbidden403IsNeverGone`,
  `FuzzFetchValueGoneOnlyOnServerReason` (`operator/internal/keyorix`),
  `TestReconcile_PlainNotFoundKeepsTarget_ReasonWipes`,
  `TestReconcile_Forbidden403KeepsTargetByteForByte`,
  `TestReconcile_AccessDenied_NeverWipesAndCountsAsRefusalInBreaker`
  (`operator/internal/controller`), server half `TestScopedSecretRefNotFoundCarriesReason`
  (`server/middleware`) and `TestRouterNotFoundCarriesNoReason` (`server/http`).
