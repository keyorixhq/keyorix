### Changed

- **Breaking:** `minimum_cli_version` is removed (ADR-108 Amendment 2: security never depends on the CLI version; a defective CLI is answered by revoking its tokens). A config that still sets it fails to load, naming the key. `GET /api/v1/version` now returns only `api_version`. See the section "minimum_cli_version is removed; the CLI reports version differences and never refuses" in `docs/UPGRADING.md`.
- Every REST response, error answers included, carries the API epoch in the `Keyorix-Api-Version` header, set by one middleware and documented in `openapi.yaml`.
- The CLI reads that header in its one HTTP transport and never refuses a command because of a version. When the epochs differ or the header is missing, it prints at most one stderr line per run naming the side to update; stdout and exit codes are unchanged. `keyorix status` and `keyorix doctor` show both versions.
- A command the server has no route for now fails with "the server does not know this command" and the side to update, instead of a bare "not found"; a missing secret and the ADR-096 403 keep their own wording, and exit codes are unchanged.
- Every CLI request carries `User-Agent: keyorix-cli/<version>`.

### Removed

- The CLI's `cli/internal/skew` package, its fuzz target and oracle-health entries, and the `minimum_cli_version` floor check in `keyorix doctor`.
