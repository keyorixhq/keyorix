- **INV-CORE-agent-lease-literal-short-own** A machine identity of type `agent` issues a
  dynamic-secret lease, by reference or by config id, only if a role granted to it at the
  config's scope lists `dynamic_secrets.lease` by name (`requireAgentLeaseRules` through
  `machineHoldsLiteralPermission`: no bypass flag, no wildcard, no `secrets.write`
  alternative), checked in `IssueLease` and, on the by-reference route, before the config
  name is looked up; a non-agent caller carrying the `keyorix-mcp` claim is refused on every
  route (`ErrMcpRequiresAgentIdentity`); a machine actor with no identity type is refused; a
  lookup error refuses. An agent cannot hold `secrets.write` at all
  (`roleGrantsAgentForbiddenPermission`, at grant and at role edit). Its
  lease lasts at most `agentLeaseMaxTTLSeconds` (default `agentLeaseDefaultTTLSeconds`),
  applied in `IssueLease` so every issue path keeps it; it cannot renew (`RenewLease`); and on
  every revoke path (`RevokeLease`, `RevokeLeasesForConfig`, `RevokeOwnLease`) it revokes
  only a lease whose issuer columns name it. `IssueLease` records the issuer from the request
  context on every path; a lease with no recorded issuer is nobody's for revoke-own. Why:
  ADR-061 Amendment 1 §4 (an agent's admin role must not widen its lease authority).
  Guard: `internal/core` `TestAgentLease_SQLite` / `TestAgentLease_Postgres`
  (`AdminRoleWithoutPermissionRefused`, `TTLAbove3600IsClamped`, `NoRenew`,
  `AgentAdminCannotRevokeOthersOnAnyRoute`, `OtherIdentityLeaseRefused`,
  `LookupErrorFailsClosed`), `TestAgentLease_ExistingRoutesKeepAgentRules`,
  `TestAgentLease_IdRouteNeedsLiteralLeasePermission`, `TestAgentRole_SecretsWriteRefused`; `server/http` `TestAgentLease_HTTPIssueByRefAndRevokeOwn`,
  `TestAgentAccess_NoValueOrCredentialInResponse`.
