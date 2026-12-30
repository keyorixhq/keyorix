### Security

- Every secret-name listing by a machine identity (REST `GET /api/v1/secrets`, gRPC
  `ListSecrets`, `GET /api/v1/agent/access`, `GET /api/v1/dynamic-secrets/configs`, gRPC
  `DynamicSecretService.ListConfigs`, `GET /api/v1/projects/{id}/drift`) now writes one `machine_identity.names_listed`
  audit row with the identity, the scope, the number of names returned and the client claim.
  The row carries no names.

### Fixed

- `keyorix-mcp`: `KEYORIX_MCP_MAX_LIST_CALLS` (default 100) now bounds `keyorix_list_secrets`
  calls per process. The counter was never incremented, so the cap never applied. A call past
  the cap returns a tool error `session list limit reached (N); start a new session or raise
  KEYORIX_MCP_MAX_LIST_CALLS` and does not reach the server.
