## keyorix-mcp enforces KEYORIX_MCP_MAX_LIST_CALLS

**What changes.** `KEYORIX_MCP_MAX_LIST_CALLS` (default 100) now limits how many
`keyorix_list_secrets` calls one `keyorix-mcp` process serves. Before, the counter was never
incremented and listings were unbounded. Every call counts, including one the server refuses. The
call after the cap returns a tool error, `session list limit reached (N); start a new session or
raise KEYORIX_MCP_MAX_LIST_CALLS`, and does not reach the server.

**What to do.** Nothing for an assistant session that lists fewer than 100 times. A long-running
host that lists more often must restart the `keyorix-mcp` process or raise the variable.
