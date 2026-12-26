# Keyorix Connect: who can read a connector

Keyorix Connect reads secrets from an external store (AWS Secrets Manager, GCP
Secret Manager, Azure Key Vault, Vault) through a configured connector, on
demand. Values are never stored. This page covers who may list connectors and read through
them: REST `GET /api/v1/connect/connectors` and
`POST /api/v1/connect/{name}/secret:read`, and gRPC `ConnectService.ListConnectors` and
`ConnectService.ReadSecret`. REST and gRPC decide the same way.

## Every connector has an owner

Each connector in the `connect` configuration carries `scope` (ADR-082):

- `scope: project` with `project: <project name>`: the connector belongs to that
  project.
- `scope: platform`: the connector belongs to no project and serves the whole
  install.

## The decision, in order

1. **`connect.read`.** The caller must hold the `connect.read` permission through a
   role that lists it, assigned either
   - at the **global** scope (install-wide). This reaches every connector the next
     steps allow, or
   - in the **project that owns the connector**. This reaches that project's
     connectors only. It never reaches another project's connector or a
     `scope: platform` connector.

   A role assigned at one environment of a project does not count as project
   scope. The permission bypass of `project_admin` does not count either: a
   project administrator needs a role that actually lists `connect.read`.
2. **Ownership.** For a `scope: project` connector the caller must hold some role
   in that project, or a role at the global scope. For a `scope: platform`
   connector the caller needs `connect.platform.use` at the global scope.
3. **Delegation.** A `ConnectRefGrant` (ADR-045) can open specific references of a
   connector to a role outside its owning project. The reader still has to pass
   step 1 for that connector. For someone outside the owning project that means
   global `connect.read`. A grant does not stand in for `connect.read`.
4. **Per-reference grants and `allowed_refs`.** These narrow which references can
   be read, as before.

Anything else is refused. The refusal does not say which step failed or whether
the connector exists. Another project's connector and a name that does not exist
get the same 403 (REST) or `PermissionDenied` (gRPC):

```
Insufficient permissions: Keyorix Connect needs the connect.read permission, held at global scope or in the project that owns the connector, through a role that lists connect.read. No built-in project role includes it; ask an administrator to grant it.
```

`ListConnectors` names only connectors the caller could read: for a project-scope
holder, the connectors of the projects where they hold `connect.read`.

## Who holds `connect.read` out of the box

Only `admin` and `system_admin`, both assigned at the global scope. No built-in
project role (`project_admin`, `project_developer`, `project_viewer`,
`project_auditor`, the agent roles) and none of `editor`, `viewer`,
`system_auditor`, `system_viewer` or `alert_operator` includes it. Upgrading
therefore gives nobody new Connect access. `TestBuiltinRoles_ConnectReadOnlyOnGlobalAdmins`
(`internal/core`) fails if a built-in role gains it.

To let a project's team read that project's connectors, an administrator creates a
role that lists `connect.read` (`POST /api/v1/roles` with
`{"name": "connect-reader", "description": "Read this project's Connect connectors", "permissions": ["connect.read"]}`;
a role created this way is assignable at a project scope by default). The
administrator then assigns the role in that project:

- a user: `keyorix rbac assign-role --user alice@example.com --role connect-reader --project payments`
- a machine identity: `POST /api/v1/projects/{id}/machine-identities/{machineId}/roles` with
  `{"role_id": <id>}`

## Machine identities and tokens

- **Machine identities** (CI jobs, agents) hold roles only in their own project. A
  machine identity whose role in its project lists `connect.read` can read that
  project's connectors. It cannot reach other projects' connectors or platform
  connectors.
- **Personal access tokens** keep their restriction (ADR-042). A token restricted
  to project A reaches only project A's connectors, even when its owner holds
  `connect.read` globally.

## Multi-factor authentication

When access comes through the project path, the owning project's MFA policy
(ADR-037) applies, as on any other project route. Access through global
`connect.read` behaves as before.

## Audit

A read that passes the `connect.read` check is audited, and so is a refusal at
the ownership, platform or delegation step. The recorded reason names the step:
`ownership_denied`, `platform_permission_denied`, `delegation_denied`. A refusal
at the `connect.read` step itself is answered before the connector is looked up
and is not written as a Connect audit event. That was already the case before
project-scope `connect.read`.
