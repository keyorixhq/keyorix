### Fixed
- **The MCP how-to no longer says the CLI grants `project_agent_static_values` at project scope only.** `docs/howto-enable-mcp.md` now shows `keyorix machine grant-role --environment` to release values for one environment, and how to revoke such a grant.
- **The web machine-identity form now offers the `node` type** the server has always accepted. A test fails when the web list and `pkg/machinetypes` differ.
