## `keyorix-mcp` needs an agent identity, and values are released by grant

**Who is affected.** Anyone who runs `keyorix-mcp` (an AI assistant reading secrets) with a
token that does not belong to an identity of type `agent`: a CI, service or `automation`
machine identity, or a personal token. This was the documented setup before ADR-061
Amendment 1 (`--type automation` or `--type service`, role `project_viewer`).

**What changes.** The server refuses every value read that arrives with the
`X-Keyorix-Client: keyorix-mcp/<version>` header from a non-agent identity: HTTP 403
`McpRequiresAgentIdentity`. The assistant is told:

```text
this token is not an agent identity; create one with `keyorix machine create --name <name> --type agent --project <p>` and use its token
```

An `agent` identity also does not receive a static secret's value until an administrator
grants it `project_agent_static_values`; until then it is refused with 403
`SecretValueNotReleasedToAgent`, and the assistant is told the command to ask for. An old
setup keeps listing secrets and stops returning values. Nothing else about the server,
the CLI or CI tokens changes: a CI identity used directly (not through `keyorix-mcp`) is
unaffected.

**Move an existing setup** (as a project administrator, replacing `assistant` and `default`):

1. Create the identity: `keyorix machine create --project default --name assistant --type agent`.
2. Give it the baseline role: `keyorix machine grant-role assistant --project default --role project_agent`.
3. Only if the assistant must read values, release them: `keyorix machine grant-role assistant --project default --role project_agent_static_values`.
   This releases every static secret in the project the identity may read. A `restricted`
   secret is never released to an agent while a restricted-secret gate is on.
4. Issue a token to a file: `keyorix machine token issue assistant --project default --name mcp --expires-in-days 30 --output-file ./mcp.token`.
5. In the assistant's configuration replace `KEYORIX_TOKEN` (or `KEYORIX_TOKEN_FILE`) with the new token.
6. Revoke the old identity or token: `keyorix machine revoke <old-name> --project default --force`.

**Upgrade the Keyorix server and `keyorix-mcp` together.** A `keyorix-mcp` of this release
passes no value to the assistant when the server does not mark its response with
`X-Keyorix-Agent-Policy: 1` ("the Keyorix server is older than this keyorix-mcp; upgrade the
server"), because a server older than the release gate would hand out every value.

Walk-through with real output: [howto-enable-mcp.md](../howto-enable-mcp.md).
