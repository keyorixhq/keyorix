- **INV-CORE-agent-lease-literal-short-own** A machine identity of type `agent` issues a
  dynamic-secret lease by reference only if a role granted to it at the config's scope lists
  `dynamic_secrets.lease` by name (`requireLeaseIssueAuthority` through
  `machineHoldsLiteralPermission`: no bypass flag, no wildcard, no `secrets.write`
  alternative), checked before the config name is looked up; a lookup error refuses. Its
  lease lasts at most `agentLeaseMaxTTLSeconds` (default `agentLeaseDefaultTTLSeconds`),
  applied in `IssueLease` so every issue path keeps it; it cannot renew (`RenewLease`); and on
  every revoke path (`RevokeLease`, `RevokeLeasesForConfig`, `RevokeOwnLease`) it revokes
  only a lease whose issuer columns name it. `IssueLease` records the issuer from the request
  context on every path; a lease with no recorded issuer is nobody's for revoke-own. Why:
  ADR-061 Amendment 1 §4 (an agent's admin role must not widen its lease authority).
  Guard: `internal/core` `TestAgentLease_SQLite` / `TestAgentLease_Postgres`
  (`AdminRoleWithoutPermissionRefused`, `TTLAbove3600IsClamped`, `NoRenew`,
  `AgentAdminCannotRevokeOthersOnAnyRoute`, `OtherIdentityLeaseRefused`,
  `LookupErrorFailsClosed`), `TestAgentLease_ExistingRoutesKeepAgentRules`; `server/http` `TestAgentLease_HTTPIssueByRefAndRevokeOwn`,
  `TestAgentAccess_NoValueOrCredentialInResponse`.
