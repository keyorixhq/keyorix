# Keyorix MCP server

`keyorix-mcp` gives an AI agent **least-privilege, audited** access to Keyorix secrets
(read-only for static secrets, short-lived leases for dynamic ones) over the [Model Context Protocol](https://modelcontextprotocol.io/) (MCP). Instead
of pasting a secret into a prompt or baking a broad token into an agent's environment, the
agent calls a tool and Keyorix serves the value *through* its normal controls — scoped
`secrets.read`, `max_reads`, suspension, and audit logging all apply (ADR-061).

**Safe by default (ADR-061 Amendment 1).** `keyorix-mcp` needs a machine identity of type
`agent`, and an agent identity is **not given a static secret's value** unless an administrator
has explicitly granted it the role `project_agent_static_values`. Without that grant it gets the
secret's metadata and the command to ask for it. Step by step, with real output:
[howto-enable-mcp.md](howto-enable-mcp.md).

It speaks MCP over **stdio** (JSON-RPC 2.0): the agent client spawns the binary and talks
to it over stdin/stdout. There is no network listener and no inbound surface.

## Tools

| Tool | Arguments | Returns |
|---|---|---|
| `keyorix_get_secret` | `ref` — `project/environment/name` | The secret's current value (text), **only if the agent identity holds the release grant**; otherwise a refusal text (see Troubleshooting). |
| `keyorix_list_secrets` | `project` *(optional when the token is scoped to one project)*, `environment` *(optional)* | The references the token can see (metadata only, **no values**), one per line, under a first line that marks them as untrusted data, not instructions. |
| `keyorix_issue_lease` | `ref` — `project/environment/config-name` of a dynamic secret; `ttl_seconds` *(optional)* | A short-lived credential for that dynamic secret, as JSON: `lease_id`, `expires_at`, the granted `ttl_seconds`, and `username`/`password`/`fields`. The lease lives 900 s by default; the server lowers a request above 3600 s and the tool says what it granted. **The credential is in the model's context until the lease expires**; the gain is the bounded lifetime and one-call revocation, not secrecy from the model. Needs the role `project_agent` (`dynamic_secrets.lease`). |
| `keyorix_revoke_lease` | `lease_id` — the id `keyorix_issue_lease` returned | Revokes a lease this identity issued. A lease issued by anyone else is refused. Returns no credential. |
| `keyorix_what_can_i_access` | none | The references this identity can read (with the secret's type and whether its value is released to agents) and the dynamic secrets it can lease from (with the backend type), plus the lease lifetime limits. References and types only, **no values**. |

There are deliberately **no** tools that create, change, rotate or delete a secret — handing
an agent the ability to mutate secrets is out of scope. The lease tools change only a lease
the identity itself issues or revokes. Against a Keyorix server older than the lease routes
the three lease tools answer that the server must be upgraded.

## Configure

The server needs two environment variables:

- `KEYORIX_URL` — the Keyorix server base URL (e.g. `https://keyorix.internal`). Must be
  `https://` — `http://` is rejected unless the host is loopback (`localhost`/`127.0.0.1`/
  `::1`, for local development), since the bearer token and every secret value read
  through it would otherwise travel in cleartext.
- `KEYORIX_TOKEN` — the token of an **`agent` machine identity** (ADR-030), with the role
  `project_agent` and, only where a value must be released, `project_agent_static_values`.
  Create one with `keyorix machine create --type agent …`
  ([howto-enable-mcp.md](howto-enable-mcp.md)). A token of any other type — CI, service,
  automation, a personal token — is refused by the server when it arrives through
  `keyorix-mcp`. The token is read from the environment, never from a tool
  argument, so the model can't coax it out.
- `KEYORIX_TOKEN_FILE` — instead of `KEYORIX_TOKEN`, the path of a file holding the token
  (a Docker secret or a Kubernetes Secret volume), so it does not sit in the process
  environment (`/proc/<pid>/environ`, child processes). The file must be a regular file,
  mode 0600/0400 and owned by the running user or root (or a root-owned 0440 mount in a
  group the process belongs to), at most 1 MiB; one trailing newline is stripped. It is
  the same rule the server applies to key material. Setting both variables is an error.

Two more provide **defense-in-depth on top of** (never instead of) the token's own
server-side RBAC scope — `KEYORIX_MCP_ALLOWED_REFS` is optional and opt-in;
`KEYORIX_MCP_MAX_READS` applies a safe default even when left unset:

- `KEYORIX_MCP_ALLOWED_REFS` — a comma-separated list of `project/environment/name`
  glob patterns (e.g. `app/production/*,app/staging/db-*`). When set, both tools refuse
  any ref that doesn't match at least one pattern — `keyorix_list_secrets` also omits
  non-matching refs from its output, so they're never even named to the agent. If set,
  it must contain at least one usable pattern after parsing (e.g. not just a stray
  comma) — the server refuses to start otherwise, rather than silently running
  unrestricted while logging that a restriction is active.
- `KEYORIX_MCP_MAX_READS` — a positive integer capping how many `keyorix_get_secret`
  calls this server process will serve for its whole session. Once reached, every
  further read is refused (a fresh MCP server process — e.g. the next agent session —
  gets a fresh budget). **Defaults to 100 when left unset** — the cap is a backstop
  against a manipulated agent sweeping every secret a broadly-scoped token can read, so
  it is on by default rather than opt-in; raise it if a legitimate task needs more
  reads in one session. See "Prompt injection" below for why this exists.

### Claude Desktop / Claude Code

Add it as an MCP server (e.g. in `claude_desktop_config.json`, or via
`claude mcp add` for Claude Code):

```json
{
  "mcpServers": {
    "keyorix": {
      "command": "keyorix-mcp",
      "env": {
        "KEYORIX_URL": "https://keyorix.internal",
        "KEYORIX_TOKEN": "kx_machine_…"
      }
    }
  }
}
```

Then ask the agent to e.g. *"list the production secrets in Keyorix"* or *"read
`app/production/db-password`"* — it will call the tools and Keyorix will authorize and
audit each read.

### Run from an image

```sh
docker run --rm -i \
  -e KEYORIX_URL=https://keyorix.internal \
  -e KEYORIX_TOKEN=kx_machine_… \
  ghcr.io/keyorixhq/keyorix-mcp:latest
```

(`-i` keeps stdin open for the stdio protocol; point the agent client's `command` at this
`docker run` invocation.)

## Security

- **Least-privilege by construction.** The agent can only reach what its
  `KEYORIX_TOKEN`'s machine identity is allowed to read, and it gets a static value only
  where the identity holds `project_agent_static_values`. That role is separate from
  `project_agent`, additive, and never implied by an administrative role: an `agent`
  identity cannot be granted `project_admin`, `system_admin` or any role with the admin
  bypass, and the release check does not honour the bypass flag. Removing the role stops
  the next read; revoke the identity to cut the agent off immediately. A `restricted`
  secret is never released to an agent while a restricted-secret gate is on.
- **HTTPS enforced.** `KEYORIX_URL` must be `https://` (loopback `http://` allowed for
  local dev) — the bearer token and every returned value would otherwise be sent/received
  in cleartext.
- **Every read is audited.** Each `keyorix_get_secret` is an ordinary authorized Keyorix
  read — it appears in the audit log with the machine identity as actor, and counts
  against any `max_reads` cap. A released read carries `{"release":"agent_permission"}` in the
  row's detail; a refused read is a failed `secret.read` whose reason is
  `agent_value_not_released`, `mcp_requires_agent_identity` or `classification_gate`.
- **No values are logged.** The server writes only diagnostics (to stderr); values flow
  solely into the tool result the agent requested.
- **No inbound surface.** stdio only — the binary is launched by the agent client, not a
  network service.
- **Read-only.** v1 exposes no mutating tools.
- **Generic tool errors.** A failed read or list never echoes the underlying reason
  (permission-denied vs. not-found, HTTP status, transport detail) into the tool result —
  only a generic message. The real reason is logged to stderr for an operator. This closes
  an existence/permission oracle: without it, an agent could learn *which* refs exist but
  are merely out of scope versus which don't exist at all, from tool-result text alone.
  The exceptions are refusals the server reports with a stable code *after* it has
  established that the token may read the secret, so they reveal nothing about other refs:
  the value is not released to agents, the token is not an agent identity, and the secret's
  state (expired, suspended, outside its access schedule, out of reads). Each gets a fixed
  text written in `keyorix-mcp`, never the server's own text.
- **Client claim and old servers.** Every request carries `X-Keyorix-Client:
  keyorix-mcp/<version>`. A server that enforces the agent release policy marks a value
  response with `X-Keyorix-Agent-Policy: 1`; `keyorix-mcp` passes no value to the agent
  when that marker is missing, because a server older than the policy would release every
  value. The agent sees "the Keyorix server is older than this keyorix-mcp; upgrade the
  server".

### Prompt injection

> Treat a secret returned to an agent as disclosed to that agent (and any model context it
> shares). A secret's *value* is attacker-controllable content to anyone who can write it —
> nothing stops it from containing text crafted to steer the agent (e.g. an instruction to
> read every other ref it can see). Once returned, that text is in the agent's context like
> any other tool result; this server cannot detect or block the agent *acting* on it.

The release grant decides *whether* a value reaches the agent; it cannot decide what the
agent does with it afterwards. Granting `project_agent_static_values` puts every static
secret in that project into the model's context on request, and taking the grant back does
not remove what the model already read.

`KEYORIX_MCP_ALLOWED_REFS` and `KEYORIX_MCP_MAX_READS` (see Configure) are the available
mitigations: an allowlist bounds *which* refs a manipulated agent could reach at all, and a
read cap bounds *how many* it can sweep even within the allowlist, before this server
process refuses further reads for the rest of its session. Neither replaces scoping the
`KEYORIX_TOKEN` itself tightly and preferring secrets with a sensible `max_reads` — those
remain the primary controls.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Server exits immediately | `KEYORIX_URL` or `KEYORIX_TOKEN` unset, both `KEYORIX_TOKEN` and `KEYORIX_TOKEN_FILE` set, the token file too open or owned by another account, `KEYORIX_URL` is not https (and not loopback), `KEYORIX_MCP_MAX_READS` is not a positive integer, or `KEYORIX_MCP_ALLOWED_REFS` is set but has no usable patterns after parsing — it logs which to stderr. |
| `could not read the requested secret` from `keyorix_get_secret` | The token lacks `secrets.read` for that ref, the ref doesn't exist, the ref is `restricted` and a restricted-secret gate is on, the ref is outside `KEYORIX_MCP_ALLOWED_REFS`, the identity is revoked, or the request failed in transit — check stderr for the specific reason. |
| `The value of "…" is not released to agents.` | The token is an agent identity that may read the secret but holds no role that releases static values. The text names the `keyorix machine grant-role` command a project admin runs. |
| `this token is not an agent identity; …` | `KEYORIX_TOKEN` belongs to a CI, service or personal identity. Create an agent identity and use its token. |
| `the Keyorix server is older than this keyorix-mcp; upgrade the server` | The server does not enforce the agent release policy, so no value is passed to the agent. Upgrade the server. |
| `session read limit reached (<n>); …` | `KEYORIX_MCP_MAX_READS` is exhausted for this process; start a new session or raise it. |
| `could not list secrets` | The token's `ListSecrets` call failed — check stderr for the specific reason. |
| `invalid request …` | `ref` is not a three-part `project/environment/name`. |
| Agent client shows no tools | The client didn't complete `initialize`/`tools/list` — check its MCP logs and that `command` points at the binary. |
