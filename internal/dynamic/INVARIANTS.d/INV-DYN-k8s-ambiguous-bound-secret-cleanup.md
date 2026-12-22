- **INV-DYN-k8s-ambiguous-bound-secret-cleanup** When `KubernetesEngine.Issue` (revocable) cannot
  tell whether its bound-Secret create succeeded — the request was sent in full and the answer was a
  2xx whose body is empty, truncated, not JSON or carries no `metadata.uid`, or no answer arrived
  (connection lost, timeout, caller context cancelled after the write) — it deletes that Secret by
  the name it generated, on a fresh 10 s context detached from the caller's, before returning the
  error. After a definite refusal (401/403, 409 AlreadyExists, any other non-2xx, a refused
  redirect, a request that never left) it deletes nothing: after 409 the Secret is not ours. If the
  cleanup delete fails, the returned error and a log line name the namespace and Secret
  ("could not be deleted (delete it manually)"); neither carries the admin bearer token, and no
  lease token exists yet. Why: keyorix issue #5790. Guard: `internal/dynamic`
  `TestK8sBoundSecretAmbiguousCreate_DeletedByGeneratedName`,
  `TestK8sBoundSecretAmbiguousCreate_CallerCtxCancelled_CleanupStillRuns`,
  `TestK8sBoundSecretAmbiguousCreate_CleanupFails_NamesSecret`,
  `TestK8sBoundSecretDefiniteRefusal_DeletesNothing`, `TestK8sBoundSecretCreateNeverSent_NotAmbiguous`,
  and `TestUpstreamReplyOracle_Kubernetes` (route `k8s.Issue/bound-secret`, no known-open rows: a
  refused Issue must leave no bound Secret on the peer). **Not covered**: an API-server 5xx (for
  example a 504 Timeout, which Kubernetes documents as "may still be processing") is treated as a
  definite refusal, so a Secret created behind it is left until an operator removes it; the
  cleanup after a failed TokenRequest still uses the caller's context and ignores its error.
