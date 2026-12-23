### Security

- A role held by an `agent` machine identity can no longer gain an administrative
  permission (secrets.delete, secrets.admin, roles.*, users.write/delete, system.*):
  adding one through the role permission API or a role update is refused with 403,
  naming how many agent identities hold the role. Remove the role from those agents
  first, or add the permission to a role no agent holds (#5811).
