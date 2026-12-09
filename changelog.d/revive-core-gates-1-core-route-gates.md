### Security

- Core now checks the route permission for time-bound group role grants
  (`POST /api/v1/groups/{id}/roles` with `expires_at`): users.read and roles.assign
  at the global scope, as it already does for the permanent grant on the same
  route. A principal holding roles.assign only inside one project, human or
  machine, is refused with a permission error when it calls core directly. The
  REST route already refused it; this is defence in depth (#4161).

### Testing

- `TestCoreGateParity_AssignGroupRoleWithExpiry` and
  `TestCoreGateParity_AssignGroupRoleWithExpiry_Machine` fail on the previous
  code and pass with the gate.
