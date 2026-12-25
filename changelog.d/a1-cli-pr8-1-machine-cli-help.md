### Added

- `keyorix machine grant-role` takes `--environment <name>` to scope the grant to one environment of the project (ADR-061 Amendment 1, §7 PR 8). Without the flag the request is unchanged and the grant covers every environment. An environment the project does not have is refused with the names of the ones it has.
- `keyorix machine revoke-role` takes the same `--environment <name>`. An environment-scoped grant can be removed only with it; without the flag the command removes the project-wide grant only.

### Changed

- `keyorix machine --help`, `machine create --help` and `machine grant-role --help` state how an `agent` identity behaves: it does not receive secret values by default, and a value reaches it only after an administrator grants it `project_agent_static_values` in that project (the wording of `docs/howto-enable-mcp.md`).
