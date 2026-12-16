- **INV-ROTATION-awsiam-at-cap-evicts-inactive-only** At the IAM two-key cap the AWS IAM
  executor (`AWSIAMExecutor.GenerateUpstream`) deletes ONLY a key whose status is positively
  `Inactive` before `CreateAccessKey`. If both keys are Active (or a status is unset/unknown) it
  deletes nothing, does not call `CreateAccessKey`, and returns an error telling the operator to
  deactivate or delete one key in AWS IAM; the rotation is then retried (the executor surfaces the
  error, the run is recorded as failed and nothing is stored). There is no "oldest" or `prior[0]`
  fallback: an upstream key that may be in use is never deleted by the at-cap path, because a
  create that fails after such a delete would strand the operator without the working credential.
  Deleting the prior keys AFTER a successful create (gated on a non-empty key id and secret) is
  unchanged. Why: keyorix issue #5606, owner decision 2026-12-16 (option i).
  Guard: `internal/rotation` `TestAWSIAMAtCap_BothActiveRefusesWithoutAnyMutation`,
  `TestAWSIAMAtCap_UnknownStatusIsNotEvictable`, `TestAWSIAMAtCap_CreateFailureLeavesActiveKeyIntact`,
  `TestAWSIAMAtCap_InactiveEvictedFirstActiveUntouchedUntilCreate` and
  `TestEvictableAccessKey_OlderByCreateDate` (red against a restored fallback victim). **Not
  covered**: the gcp-service-account and azure-app executors have the same delete-before-create
  shape and are not part of this decision (UNGUARDED, TODO-ISSUE); the fakes assert the SDK call
  sequence, not real IAM behaviour, and a concurrent out-of-band key change between list and
  delete is not modelled.
