- **INV-ROTATION-commit-before-delete** A backend that implements `CommitAwareGenerator`
  (`AWSIAMExecutor`, `GCPServiceAccountKeyExecutor` and `AzureAppSecretExecutor`
  `GenerateUpstreamCommit`) creates the new credential, calls the core commit
  callback (which stores the new version) and ONLY after the callback returned nil deletes a prior
  credential. The single exception is the at-cap eviction of a positively Inactive (AWS) or named
  Disabled (GCP, #5641) key, which runs before the create (INV-ROTATION-awsiam-at-cap-evicts-inactive-only,
  INV-ROTATION-cloud-delete-ordering); Azure has no eviction (Graph refuses `addPassword` at its cap
  and nothing is removed). If the commit fails the executor deletes only the key it created in that
  call, on a fresh 30 s context detached from the caller's (so a cancelled caller still gets the
  rollback), and returns an error wrapping the commit error; if that delete fails too, or the create
  reply named no key (GCP key name, Azure keyId), the error says the new credential is live but
  unrecorded and names it where it can (resource name or keyId, never key material); no prior key is
  touched. Core calls the commit store at most once per rotation (a second call stores nothing and
  returns an error) and treats a backend that finishes without committing as a failure. Backends
  without the method keep the old order. Why: keyorix issue #5617, owner decision 2026-12-17 (variant B).
  Guard: `internal/rotation` `TestAWSIAMCommitOrder_NoDeleteBeforeCommit`,
  `TestGCPSACommitOrder_NoDeleteBeforeCommit` and `TestAzureCommitOrder_NoDeleteBeforeCommit` (a
  delete-order oracle over every scenario, plus `TestAWSIAMCommitOrder_OracleFlagsPlantedMutants`,
  which proves the oracle goes red on a delete-before-commit log), `TestAWSIAMCommit_*`,
  `TestGCPSACommit_*` and `TestAzureCommit_*` (commit fails, rollback fails, prior delete fails after
  commit, create reply lost, crash between commit and delete then a converging rerun, two priors,
  context cancelled after create); over the wire `TestHostileGCPSACommitBeforeDelete` and
  `TestHostileAzureCommitBeforeDelete` (the real IAM/Graph clients against the hostile loopback
  backend, the same oracle on the request-order log, proved red by planted mutants in
  `TestHostileCommitOraclesCatchMutants`); `internal/core`
  `TestCommitRotation_*`; class guard: `internal/rotation` `TestCommitAwareGeneratorRatchet` fails
  when a registered generate-upstream backend is not a `CommitAwareGenerator` and is not listed in
  `legacyDeleteBeforeStore`, and when a listed backend already is one; the list is empty since
  #5617 and stays empty (`TestCommitAwareGeneratorRatchet_GoesRed` proves it goes red on a planted
  legacy backend and on any listed commit-aware one). A create whose reply is unreadable commits
  nothing and deletes no prior; Azure then removes only its own new secret, GCP deletes nothing and
  names the candidates (INV-ROTATION-unreadable-create-reply). **Not covered**: a process crash between
  the commit and the prior deletes leaves the priors live until the next rotation lists and deletes
  them (modelled as a contained panic in the commit, not as a real process death); the fakes and the
  loopback backend assert the request sequence, not real IAM/Graph behaviour.
