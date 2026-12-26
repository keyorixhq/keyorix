## minimum_cli_version is removed; the CLI reports version differences and never refuses

**Who is affected.** Every install whose config sets `minimum_cli_version`, and every
script that reads `minimum_cli_version` from `GET /api/v1/version` (ADR-108 Amendment 2).

**What changes.**

- `minimum_cli_version` is removed. A config file that still sets it, even to an empty
  string, fails to load with exit 78, naming the key:
  `"minimum_cli_version" was removed in 0.98.0 (the server no longer sets a CLI version
  floor; a defective CLI is answered by revoking its tokens): remove the
  "minimum_cli_version:" line`. Delete that line and start the server again.
- `GET /api/v1/version` now returns only `{"api_version": N}`.
- Every server response, error answers included, carries the REST API epoch in the
  `Keyorix-Api-Version` header (documented in `openapi.yaml`). A proxy in front of the
  server must pass it through; if it strips it, the CLI says once that the server does not
  report its API version.
- The CLI never refuses a command because of a version. When the server's epoch differs
  from the one it was built for, or the header is missing, it prints at most one line on
  stderr per run naming the side to update. Output on stdout and exit codes are unchanged.
  `keyorix status` and `keyorix doctor` show both versions.
- When the server has no route for a command, the CLI now says "the server does not know
  this command" and which side to update, instead of a bare "not found". The exit code is
  the same as before (5 for 404, 1 for 405).
- Every CLI request carries `User-Agent: keyorix-cli/<version>`. An administrator with
  `audit.read` sees it in a secret's access log (`GET /api/v1/secrets/{id}/access-log`);
  each user sees it in their own sessions list (`GET /api/v1/auth/sessions`).

**What to do instead of a version floor.** To stop a defective CLI build, revoke the
tokens it holds (`keyorix pat revoke <token-id>`, and `keyorix user revoke-sessions --id <user-id>`
to end a user's sessions) and have the users install a fixed build.
