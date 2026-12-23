- **INV-DYN-k8s-ambiguous-bound-secret-cleanup** When `KubernetesEngine.Issue` (revocable) cannot
  tell whether its bound-Secret create succeeded — the request was sent in full and the answer was a
  2xx whose body is empty, truncated, not JSON or carries no `metadata.uid`, a 504 Gateway Timeout
  (Kubernetes: the request "may still be processing"), or no answer arrived (connection lost,
  timeout, caller context cancelled after the write) — it deletes that Secret by
  the name it generated, on a fresh 10 s context detached from the caller's, before returning the
  error. After a definite refusal (401/403, 409 AlreadyExists, any other non-2xx but 504, a refused
  redirect, a request that never left) it deletes nothing: after 409 the Secret is not ours. If the
  cleanup delete fails, the returned error and a log line name the namespace and Secret
  ("could not be deleted (delete it manually)"); neither carries the admin bearer token, and no
  lease token exists yet. The same fresh-context delete, naming a failed cleanup the same way,
  runs when the TokenRequest fails after the Secret was created. Why: keyorix issue #5790. Guard: `internal/dynamic`
  `TestK8sBoundSecretAmbiguousCreate_DeletedByGeneratedName`,
  `TestK8sBoundSecretAmbiguousCreate_CallerCtxCancelled_CleanupStillRuns`,
  `TestK8sBoundSecretAmbiguousCreate_CleanupFails_NamesSecret`,
  `TestK8sBoundSecretDefiniteRefusal_DeletesNothing`, `TestK8sBoundSecretCreateNeverSent_NotAmbiguous`,
  `TestK8sTokenRequestFailed_CallerCtxCancelled_SecretStillDeleted`,
  `TestK8sTokenRequestFailed_CleanupFails_NamesSecret`,
  and `TestUpstreamReplyOracle_Kubernetes` (route `k8s.Issue/bound-secret`, no known-open rows: a
  refused Issue must leave no bound Secret on the peer). **Not covered**: a 5xx other than 504 (for
  example a 500 or 503) is still treated as a definite refusal, so a Secret created behind it is
  left until an operator removes it.
