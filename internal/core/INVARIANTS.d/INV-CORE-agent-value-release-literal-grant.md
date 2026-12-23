- **INV-CORE-agent-value-release-literal-grant** A machine identity of type `agent` gets a
  secret value only if a role granted to it at the secret's scope lists
  `secrets.release_to_agent` by name (`requireAgentValueRelease`, a step of
  `enforceSecretReadGuardsWith`, after the classification gate and before the schedule). The
  check reads `machine_identity_roles` through `ResolveMachinePermissionAt` and ignores the
  ADR-084 bypass flag, so no admin role, wildcard or role tier releases a value. The identity
  type is a request-context value the transports set next to the machine actor
  (`server/middleware` `buildRequestContext`, `server/grpc/interceptors`
  `withAgentPolicyContext`); a machine actor whose context carries no type is refused, never
  read as "not an agent". Why: ADR-061 Amendment 1 §2 a.
  Guard: `internal/core` `TestAgentValueRelease_AdminRoleDoesNotBypass`,
  `TestAgentValueRelease_MissingIdentityTypeRefused`, `TestAgentValueRelease_NonAgentUnchanged`;
  `server/http` `TestAgentValueRelease_HTTPAndGRPCParity`.
