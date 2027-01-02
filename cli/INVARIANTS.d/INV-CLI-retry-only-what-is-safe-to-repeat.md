- **INV-CLI-retry-only-what-is-safe-to-repeat** The transport every client is built on
  (`hardenedTransport`, `cli/internal/apiclient/retry.go`) waits and retries on 429 and on 503
  with `Retry-After`, a fixed 3 times, at most 20 s per wait and 30 s in all, with the wait
  announced on stderr and never on stdout. A 429 is repeated for any method; a 503 for a read;
  a 503 for a request that changes something only for the two fixed auth-gate lookup-failed
  sentences and the admission refusal (`Overloaded`, ADR-142), which are written before the
  handler runs. `storage_unavailable` is not repeated
  for such a request: the server also answers it, in the same text, when a commit's outcome is
  unknown (COMMIT-OUTCOME-503-1), so the change may have landed. `audit_unavailable`,
  `MutationPartiallyApplied`, the SQLite "busy" answer and any unknown body are never repeated,
  and login, MFA, password and other credential calls are never repeated at all. The last answer
  is returned unchanged, so exit codes do not move; `KEYORIX_NO_RETRY=1` switches it off. Guard:
  `cli/internal/apiclient/retry_test.go:TestRetry503OnlyWhenNothingWasDone`,
  `TestRetryNeverRepeatsCredentialCalls`, `TestRetryStopsAfterFixedNumberAndKeepsLastAnswer`.
