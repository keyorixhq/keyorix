## Keyorix Connect accepts `connect.read` held in the connector's owning project

Up to now, the Keyorix Connect read routes (`GET /api/v1/connect/connectors`,
`POST /api/v1/connect/{name}/secret:read`, gRPC `ConnectService.ListConnectors` and
`ConnectService.ReadSecret`) required `connect.read` at the global scope. As a
result, machine identities, which hold roles only in their own project, could
never use Connect. Now `connect.read` held in the project that owns a
`scope: project` connector also passes, for that project's connectors only. This
is the behaviour ADR-082 describes.

What changes on upgrade:

- **Nobody gains access by default.** Only `admin` and `system_admin` list
  `connect.read`, both at the global scope. No built-in project role does, and the
  permission bypass of `project_admin` does not count. Access through the project
  scope exists only where an administrator assigns a role that lists
  `connect.read` in a project.
- **Global holders see no change.** They still list and read every connector their
  ownership allows.
- **Machine identities can use Connect** once their role in their project lists
  `connect.read`, for that project's connectors.
- **A personal access token restricted to a project** now reaches that project's
  connectors when its owner holds `connect.read` there or globally. Before, such a
  token was refused on every Connect route.
- **Project MFA applies.** For access through the project scope, the owning
  project's MFA policy applies (ADR-037).
- **The refusal text changed.** The 403 (REST) and `PermissionDenied` (gRPC) text
  now reads:
  `Insufficient permissions: Keyorix Connect needs the connect.read permission, held at global scope or in the project that owns the connector, through a role that lists connect.read. No built-in project role includes it; ask an administrator to grant it.`
  It is the same for another project's connector and for a connector that does
  not exist. A script that matches the text should match the status code (403)
  instead.

Who can read what, and how to grant it: [Keyorix Connect access](../operator/connect-access.md).
