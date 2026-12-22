### Fixed
- **`keyorix machine grant-role` no longer tells an administrator to "ask a project admin" when an agent identity is refused an administrative role.** The refusal prints the server's reason (an agent identity cannot hold an administrative role or permission) and what to grant instead; an ordinary 403 keeps the generic hint (#5880).

### Documentation
- **The MCP demo scenario shows the agent-identity flow.** `scripts/demo/scenario-mcp-readonly.sh` creates the assistant with `--type agent` and `project_agent`, shows the refused value read, grants `project_agent_static_values` and then shows the read (#5879).
- **State map: the secret delete rows no longer say "no trailing audit write remains".** The `secret.deleted` row is in the transaction; best-effort dependency-lifecycle rows are written after the commit (#5613).

### Testing
- **The two MFA recovery-code parity tests run on file-backed SQLite and on Postgres** (`KEYORIX_TEST_PG_DSN`), so a row written outside the open transaction is visible to them; the SCIM locked-login assertion message claims only what the test proves (#5613).
