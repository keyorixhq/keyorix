- **INV-DYN-revoke-not-found-needs-explicit-signal** An engine's `Revoke` returns nil
  (so the lease is stamped `revoked`) only on a success answer or on a *verified*
  not-found, never on a bare status code. The Kubernetes bound-Secret DELETE
  (`deleteBoundSecret`) accepts a 404 as "already gone" only when the body (read with a
  64 KiB bound, one JSON value, never echoed) is a `Status` object with reason
  `NotFound`; a 404 with an empty, HTML, other-JSON, other-reason or oversized body is an
  error, so the lease stays unrevoked and is retried: a proxy, an ingress or the wrong
  host can answer 404 while the bound token still works. 401/403/5xx handling is
  unchanged. MongoDB `dropUser` UserNotFound (code 11) is already a typed server command
  error from a connection that authenticated, so it is the explicit signal and stays;
  `DROP ... IF EXISTS` (Postgres, MySQL) and Redis `ACL DELUSER` (count 0) are explicit in
  the protocol. Limit: a body can be forged by whoever sits on the path with a valid TLS
  identity; this closes the bare-status-code gap, not a malicious API server. Why:
  `deleteBoundSecret` / `isK8sNotFoundStatus` (`kubernetes.go`), issue #5597. Guard:
  `TestK8sHostileRevoke404`, `FuzzK8sTokenRequestHostileAPI` (oracle
  `O5/revoke-404-unverified`), `TestRealK8sMinter_DeleteBoundSecret_Bare404_IsError`,
  `TestK8sRevoke_StatusHandling`, `TestK8sRevoke_NotFoundStatusIsIdempotent`
  (`internal/dynamic`).
