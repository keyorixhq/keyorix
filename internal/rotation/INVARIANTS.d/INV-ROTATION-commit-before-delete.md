- **INV-ROTATION-commit-before-delete** A backend that implements `CommitAwareGenerator`
  (`AWSIAMExecutor.GenerateUpstreamCommit`) creates the new credential, calls the core commit
  callback (which stores the new version) and ONLY after the callback returned nil deletes a prior
  credential. The single exception is the at-cap eviction of a positively Inactive key, which runs
  before the create (INV-ROTATION-awsiam-at-cap-evicts-inactive-only). If the commit fails the
  executor deletes only the key it created in that call and returns an error wrapping the commit
  error (if that delete fails too, the error names the orphaned new key id); no prior key is
  touched. Core calls the commit store at most once per rotation (a second call stores nothing and
  returns an error) and treats a backend that finishes without committing as a failure. Backends
  without the method keep the old order. Why: keyorix issue #5617, owner decision 2026-12-17 (variant B).
  Guard: `internal/rotation` `TestAWSIAMCommitOrder_NoDeleteBeforeCommit` (a delete-order oracle over
  every scenario, plus `TestAWSIAMCommitOrder_OracleFlagsPlantedMutants`, which proves the oracle
  goes red on a delete-before-commit log) and `TestAWSIAMCommit_*`; `internal/core`
  `TestCommitRotation_*`; class guard: `internal/rotation` `TestCommitAwareGeneratorRatchet` fails
  when a registered generate-upstream backend is not a `CommitAwareGenerator` and is not listed in
  `legacyDeleteBeforeStore`, and when a listed backend already is one, so the list only shrinks
  (`TestCommitAwareGeneratorRatchet_GoesRed` proves it goes red). **Not covered**: the
  gcp-service-account and azure-app executors still delete before the caller stores (listed in
  `legacyDeleteBeforeStore`, tracked by #5617); the fakes
  assert the SDK call sequence, not real IAM behaviour; a process crash between the commit and the
  prior delete leaves the prior key live and is not modelled.
