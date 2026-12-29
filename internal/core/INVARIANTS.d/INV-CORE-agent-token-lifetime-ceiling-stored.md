- **INV-CORE-agent-token-lifetime-ceiling-stored** A non-revoked token of an `agent` machine
  identity stored with no expiry, or one later than `created_at` + `AgentMachineTokenMaxLifetimeDays`
  (the mint-time constant of INV-CORE-agent-token-lifetime-ceiling, no second number), has its
  expiry lowered to that bound by `CapAgentTokenLifetimes`, which the server runs at every start
  (`ReconcileAgentTokenLifetimes`). Each row is lowered by a conditional UPDATE
  (`CapMachineIdentityCredentialExpiry`: `expires_at IS NULL OR expires_at > bound`) that never
  moves an expiry later, so a second run or a second replica matches nothing and writes no event;
  every lowered token gets one `machine_identity.token_lifetime_capped` row in the same transaction
  (`withAuditedMutation`), and an error commits nothing so the next start retries. Revoked
  tokens, tokens within the bound and tokens of other identity types are not touched; the
  authentication read path is unchanged (no extra query). Why: AGENT-TOKEN-CLAMP-1, the mint-time
  ceiling left every earlier agent token authenticating past it. Guard: internal/core
  `TestAgentTokenLifetimeCap_StoredTokens` (SQLite and PostgreSQL),
  `TestAgentTokenLifetimeCap_TwoReplicasOnePostgres`,
  `TestAgentTokenLifetimeCap_ErrorCommitsNothingAndRetries`.
