- **INV-CORE-agent-role-widening-refused** A role that a machine identity of type `agent`
  holds (at any scope, in any state) never gains an admin-tier permission (`roleIsAdminTier`:
  secrets.delete, secrets.admin, roles.assign/write/delete, users.write/delete,
  system.write/admin) or `secrets.write` (owner decision 2026-12-25; both through
  `roleGrantsAgentForbiddenPermission`, grant and edit alike). `AssignPermissionToRole` and `UpdateRole` refuse that widening inside
  the role edit's transaction with the role row locked (`requireNoAgentHoldsAdminWidening`,
  `ErrAgentRoleWideningDenied`, the text names the agent count), and `AssignMachineRole`
  repeats its agent admin-tier check under the same lock in its own transaction, so a grant
  and a widening cannot both pass on stale state. No role edit changes a role's name or its
  bypass flag, so permission additions are the only way a held role becomes administrative.
  There is deliberately no use-time re-check: secret values are released to an agent only
  through `secrets.release_to_agent` by name (INV-CORE-agent-value-release-literal-grant),
  which no admin-tier permission satisfies, and the only state this rule does not cover is a
  role widened between #5723 and this fix, a window that shipped in no release. Why: ADR-061
  Amendment 1 §2 b, #5811.
  Guard: `internal/core` `TestAgentRoleWidening_AssignPermissionToRoleRefused`,
  `TestAgentRoleWidening_UpdateRoleRefused`, `TestAgentRoleWidening_UnaffectedEditsAllowed`,
  `TestAgentRoleWidening_GrantRecheckedInTransaction`, `TestAgentRole_SecretsWriteRefused`,
  and the forced two-replica Postgres interleaving through the real `AssignMachineRole` and
  `AssignPermissionToRole`, `TestConcurrency_AgentRoleGrantVsWidening_CrossReplicaPostgres`.
