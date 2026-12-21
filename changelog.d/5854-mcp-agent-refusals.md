### Changed

- `keyorix-mcp` sends `X-Keyorix-Client: keyorix-mcp/<version>` on every request. When the server refuses a value read because it is not released to agent identities, or because the token is not an agent identity, the agent now gets a fixed text saying what to do instead of `could not read the requested secret`; the four secret-state refusals (expired, suspended, outside schedule, out of reads) and the `KEYORIX_MCP_MAX_READS` cap are named too. Not-found and no-permission stay generic.
- `keyorix-mcp` no longer passes a secret value to the agent when the server's response lacks `X-Keyorix-Agent-Policy: 1` (a server older than the agent release policy); it answers that the server is older and must be upgraded. Upgrade the server together with `keyorix-mcp`.
