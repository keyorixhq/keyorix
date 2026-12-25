### Added

- `keyorix machine grant-role` takes `--environment <name>` to scope the grant to one environment of the project (ADR-061 Amendment 1, §7 PR 8). Without the flag the request is unchanged and the grant covers every environment. An environment the project does not have is refused with the names of the ones it has.
