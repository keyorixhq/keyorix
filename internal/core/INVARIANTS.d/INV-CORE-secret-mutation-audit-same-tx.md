- **INV-CORE-secret-mutation-audit-same-tx** A secret mutation called with
  `WithSecretMutationAudit` (every HTTP and gRPC create, update (both HTTP paths),
  rotate, delete and folder delete, and each item of the HTTP bulk delete, where an audit
  outage fails that item with `BulkErrCodeAuditUnavailable`, retryable, and a delete writes
  one `secret.deleted` row, not that row plus a post-commit copy), every `RollbackSecret` and every `RestoreSecret`
  (undelete) writes its audit row
  (`secret.created` / `secret.updated` / `secret.rotated` / `secret.deleted` /
  `secret.rolled_back` / `secret.restored`, plus the `secret_access_logs` row where it has one) through
  the transaction-scoped store as the LAST statement of the mutation's own
  transaction (`writeMutationAuditTx`). A failed or panicking append returns
  `ErrSecretMutationAuditUnavailable`, the transaction rolls back, and nothing
  changes: no secret row, no version, no audit row, no access log. That sentinel
  wraps `ErrMutationAuditUnavailable`, so every transport answers it as the shared
  audit outage (REST 503 `audit_unavailable`, gRPC `Unavailable`; guard:
  `server/http/handlers` `TestSecretMutationAuditOutage_Is503AuditUnavailable` and
  `TestSecretCRUD_AuditRowRefused_Is503AuditUnavailable` (create, update, delete, value
  read: status, code, nothing stored), its gRPC twin `server/grpc/services`
  `TestSecretService_CRUD_AuditRowRefusedIsUnavailable`, `internal/core`
  `TestAuditUnavailableSentinelsUnwrapToTheSharedOne` (every `Err…AuditUnavailable`
  sentinel declared in core unwraps to it or is listed with its reason), and the
  derived `TestEveryAuditUnavailableReachingHandlerMapsTheOutage` /
  `TestEveryAuditUnavailableReachingRPCMapsTheOutage`, whose reaching set includes the
  methods that reach `writeMutationAuditTx`). Off-box side
  effects (SIEM forward, live tail) run only after the commit, from
  `auditForwardSink.Flush`, which recovers a panicking forwarder per event. A
  rotation of a secret with no rotation backend, and every rollback, also commits
  its timestamp in that transaction; a backend-bound rotation keeps the version
  (with its audit row) even when the later timestamp write fails, because the
  upstream credential already changed, and its `secret.rotate_backend_started` row
  is now required before the upstream is called. Why: a mutation must never commit
  without its audit record (AUDIT-MUTATION-TX-1; #3276 had made the append
  synchronous but still separate and log-only).
  Guard: `internal/core` `TestSecretMutationAudit_RowExistsIffMutationCommitted`
  (SQLite always, PostgreSQL pg-gated; error, effect-then-error and panic on the
  append), `TestSecretMutationAudit_StandardDurabilityNeverRelaxesTheMutationCommit`
  (pg-gated), `server/faultops` `TestSecretMutationAuditFailure_FailsClosedChangesNothing`
  (every REST and gRPC mutation op over the real router, no tolerance), and
  `internal/solewriter` `TestTracker_SecretMutationWithItsAuditRowIsOneFencedWrite`
  (pg-gated).
  **Untagged callers** (AUDIT-FAILCLOSED-SECRETS-1, #4719): a call without
  `WithSecretMutationAudit` writes the same in-transaction row. Core derives its
  attribution (`mutationAuditRowFor` always returns a row): the call's own actor
  through `defaultSecretMutationAudit` (`RotateSecret`'s actorID and rotatedBy, the
  bulk rotate / bulk delete / copy actor), or "system" when there is none. The
  scheduler's and the REST bulk rotate's rotations, copy (and so
  `CopyEnvironmentSecrets` / `CloneEnvironment`), the CLI's embedded bulk delete and
  `CreateFolder` (`folder.created`) are covered; none writes a post-commit copy any
  more. Guard: `TestSecretMutationAudit_UntaggedCallCommitsItsRowOrNothing` (SQLite,
  PostgreSQL pg-gated) and `server/http` `TestBulkRotate_EachRotationCommitsItsSecretRotatedRow`.
  `RestoreSecret` always writes `secret.restored` for its `actorID`; the context only
  adds username, IP and user agent. `RestoreSecret` takes the environment's named lock BEFORE its transaction (the
  storage restore's own order: lock, then transaction) and the nested storage call
  finds it held, so the append can be the transaction's last statement without
  inverting the lock order (RESTORE-SECRET-AUDIT-TX).
