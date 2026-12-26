- **INV-CORE-connect-read-project-literal** The Keyorix Connect gate
  (`AuthorizeConnectRead`, `ConnectReadAuthorityFor`, `connect_read_gate.go`) passes a
  caller holding `connect.read` at the global scope (unchanged), or holding it in the
  project that owns a `scope: project` connector, for that project's connectors only.
  The project check is literal: role IDs at {project, no environment} (user, user's
  groups, or machine identity) followed by `RoleSetHasPermission`. The
  `BypassesPermissionChecks` of `project_admin` does not count, and neither does an
  environment-scoped grant. A platform connector, `ConnectRefGrant` delegation and an
  unknown name still need global `connect.read`. Another project's connector and an
  unknown name get the same refusal. A project-restricted PAT is checked at the
  connector's project scope. A lookup fault is an outage (503 / `Unavailable`), never
  a pass. No built-in role other than `admin` and `system_admin` lists `connect.read`.
  Why: decision D-A (b) of FABLE-INFOSEC-AUTHZ-1, which aligns the code with ADR-082
  (F-082-1: machine identities could never use Connect). Guard: `internal/core`
  `TestConnectReadGate_*` and `TestBuiltinRoles_ConnectReadOnlyOnGlobalAdmins`;
  `server/http` `TestConnectRoutes_MachineIdentityProjectConnectRead`;
  `server/grpc/services` `TestConnectService_ProjectConnectReadGate`.
