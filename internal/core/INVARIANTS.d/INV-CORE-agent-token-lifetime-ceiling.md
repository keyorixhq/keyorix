- **INV-CORE-agent-token-lifetime-ceiling** A bearer token of a machine identity of type
  `agent` expires at most `AgentMachineTokenMaxLifetimeDays` (90) days after issuance: in
  `IssueMachineToken`, the one path both issue and rotation (`replace_credential_id`) take on
  REST and gRPC, `requireAgentTokenLifetime` refuses a token that never expires or expires
  later (`ErrInvalidInput`) before anything is stored and before a rotation revokes the old
  credential; the ceiling is a constant, not configuration. Tokens of other identity types are
  unaffected. A token stored before this rule is lowered to the ceiling at server start
  (INV-CORE-agent-token-lifetime-ceiling-stored). Why: FABLE-INFOSEC-MCP-1
  D-D (an agent token is held by a process an LLM steers). Guard: internal/core
  `TestAgentTokenLifetimeCeiling` (SQLite and PostgreSQL), `TestRequireAgentTokenLifetime`.
