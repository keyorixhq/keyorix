- **INV-CORE-machine-name-listing-audited** Every name-listing call by a machine identity writes
  exactly one `machine_identity.names_listed` audit row (`auditMachineNameListing`): from
  `ListSecretsInScope` (REST `GET /api/v1/secrets` machine branch, gRPC `ListSecrets`) and from
  `AgentAccess` (REST `GET /api/v1/agent/access`), including a call that returns no name. The row
  names the identity (`machine_identity_id`), the scope, the number of names returned, whether the
  list was cut, and the client claim; it never carries a secret or config name, a search term or a
  value. A user's listing writes no such row. The row is best-effort (a listing changes no state).
  Why: FABLE-INFOSEC-MCP-1 D-C (an LLM-steered client enumerates before it reads). Guard:
  internal/core `TestMachineNameListingAudit` (SQLite and PostgreSQL).
