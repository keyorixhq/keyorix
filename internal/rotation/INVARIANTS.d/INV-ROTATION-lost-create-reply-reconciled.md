- **INV-ROTATION-lost-create-reply-reconciled** When a generate-upstream backend's create call
  returns an error that is not a definite refusal (no HTTP answer: timeout, connection reset,
  cancelled caller; or a 5xx), the cloud may have created the credential, so the executor
  reconciles before it returns instead of leaving a live key nobody recorded. aws-iam
  (`AWSIAMExecutor.reconcileLostCreate`): it lists the user's keys again on a 30 s context detached
  from the caller's and deletes every key that was not in the listing taken before the create
  (the at-cap eviction victim counts as listed); a key from that first listing is never deleted;
  nothing is committed; the error wraps the create error and names a key that could not be removed,
  or says the re-list failed so a key may be live. A 4xx answer (`LimitExceeded`, `AccessDenied`)
  is a refusal: no second listing, no delete. azure-app removes only the secret carrying this
  attempt's random displayName and gcp-service-account deletes nothing and names the candidate keys
  (INV-ROTATION-unreadable-create-reply). Why: a credential the cloud holds and Keyorix never
  recorded is unrevocable by rotation and takes one of the user's two IAM key slots. Guard:
  `internal/rotation` `TestAWSIAMLostCreateReply_*` (connection reset, timeout, 503; at the cap;
  caller cancelled; delete fails; re-list fails; each asserts the prior keys survive) and
  `TestAWSIAMCreateRefused_NoReconcile`; class guard `TestEveryGeneratingBackendHasLostReplyProof`
  fails when a registered generate-upstream backend has no `lostReplyProofs` row, or a row names a
  test that does not exist, and `TestEveryGeneratingBackendHasLostReplyProof_GoesRed` proves it goes
  red on those shapes. **Not covered**: a key IAM lists late (listing lag) after the re-list is
  not removed; the ratchet proves the named tests exist, not that they exercise the behaviour; aws-iam
  deletes any key new since the first listing, which is correct only because core serialises
  rotations per backend and ref (`rotationBackendLock`), so a key created by an operator during the
  same call is also removed.
