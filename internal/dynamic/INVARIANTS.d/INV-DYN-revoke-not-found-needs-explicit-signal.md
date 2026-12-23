- **INV-DYN-revoke-not-found-needs-explicit-signal** An engine's `Revoke` returns nil
  (so the lease is stamped `revoked`) only on a success answer or on a *confirmed*
  not-found, never on a bare status code or an unconfirmed "not found". Kubernetes
  bound-Secret DELETE (`deleteBoundSecret`): a 404 counts as "already gone" only when
  its body (64 KiB bound, one JSON value, never echoed) is a `Status` object with reason
  `NotFound` AND `confirmNotFound` confirms the answer comes from the real API: a GET of
  the same Secret that also answers 404 with a NotFound `Status` (a GET that finds the
  Secret never confirms), or, only when that GET is denied (401/403), a GET `/version` on
  the same host that answers like an API server (one JSON object with `major`, `minor`, and a
  `gitVersion` starting with `v`). MongoDB `dropUser` UserNotFound (code 11) counts only
  when a `usersInfo` lookup for the same user then answers success with an empty `users`
  array. Anything else (bare 404, forged Status, confirmation failed, user still listed,
  no `users` array) returns an error wrapping `dynamic.ErrRevokeUnconfirmed`
  (`dsn.ErrRevokeUnconfirmed`); `RevokeLease` then leaves the lease `revoke_failed` with
  no `RevokedAt`, a `RevokeError` starting "revocation unconfirmed" and the audit event
  `dynamic_lease.revoke_failed` marked unconfirmed, so the sweep retries it and the
  operator sees it; a confirmed not-found stays idempotent. DESIGN NOTE: the owner asked
  for a "distinct revocation-unconfirmed state"; this is a distinct marker inside the
  existing `revoke_failed` status (no new status value), because `revoke_failed` is already
  the retried, live-counted state in every sweep and guard query. `DROP ... IF EXISTS`
  (Postgres, MySQL) and Redis `ACL DELUSER` (count 0) are explicit in the protocol and
  unchanged. Limit: a peer with a valid TLS identity that forges every answer (DELETE
  Status, GET Status or `/version`) is still believed; this closes a proxy, an ingress or
  the wrong host, not a malicious API server. A caller with delete but no get on Secrets
  relies on `/version`. Why: issue #5597. Guard: `TestK8sRevoke404Confirmation`,
  `TestMongoRevokeUserNotFoundConfirmation`, `TestK8sHostileRevoke404`,
  `FuzzK8sTokenRequestHostileAPI` (oracles `O5/revoke-404-unverified` and
  `O5/revoke-404-unconfirmed`),
  `TestRealK8sMinter_DeleteBoundSecret_Bare404_IsError`, `TestK8sRevoke_StatusHandling`,
  `TestK8sRevoke_NotFoundStatusIsIdempotent` (`internal/dynamic`),
  `TestDynamicSecrets_RevokeUnconfirmedIsNotRevokedAndRetryable` (`internal/core`).
  Not verified: a real API server or mongod, the sweep scheduler itself.
