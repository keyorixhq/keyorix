- **INV-CORE-machine-name-listing-audited** Every name-listing call by a machine identity writes
  exactly one `machine_identity.names_listed` audit row (`auditMachineNameListing`), including a
  call that returns no name. The covered entry points are `ListSecretsInScope` (REST
  `GET /api/v1/secrets` machine branch, gRPC `ListSecrets`), `AgentAccess` (REST
  `GET /api/v1/agent/access`), `ListDynamicSecretConfigs` (REST `GET /api/v1/dynamic-secrets/configs`,
  gRPC `DynamicSecretService.ListConfigs`) and `DetectProjectDrift` (REST
  `GET /api/v1/projects/{id}/drift`, which returns drifted secret key names). A new core method
  that returns secret or config names to a machine caller must call `auditMachineNameListing`
  and be added to the guard. The row names the identity (`machine_identity_id`), the scope, the
  number of names returned, whether the list was cut, and the client claim; it never carries a
  secret or config name, a search term or a value. A user's listing writes no such row. The row
  is best-effort (a listing changes no state).
  Why: FABLE-INFOSEC-MCP-1 D-C (an LLM-steered client enumerates before it reads). Guard:
  internal/core `TestMachineNameListingAudit` (SQLite and PostgreSQL), one assertion block per
  entry point.
