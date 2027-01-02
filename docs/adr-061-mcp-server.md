# ADR-061: Model Context Protocol (MCP) server

## Status

Accepted. Amendment 1 (2026-12-17, accepted 2026-12-18, #5689) replaces the value-release
rule of `keyorix_get_secret`; see the end of this ADR. The release rule is implemented
(§7 PRs 1 to 4: #5689, #5723 with #5852, #5853, #5854). §7 PR 5 is built: the server routes
for an agent lease (issue by reference, revoke-own, no renew) and the "what can I access"
route. §7 PR 6 is built: `keyorix-mcp` has the tools `keyorix_issue_lease`,
`keyorix_revoke_lease` and `keyorix_what_can_i_access` on them. §7 PR 8 (the CLI
`--environment` flag for `grant-role` and `revoke-role`, the web identity type list) is
built. §7 PR 7 is the documentation and the threat model; the demo and walkthrough part is
not done.

## Context

AI agents (Claude Desktop/Code, IDE assistants, automation) increasingly need access to
secrets to do real work — call an API, connect to a database — but the usual paths are
bad: paste a secret into a prompt, bake it into the agent's environment, or give the
agent a broad token. The Model Context Protocol (MCP) is the emerging standard for giving
an agent scoped, declarative access to external capabilities via **tools**.

Keyorix already has the right primitives for a safe answer: least-privilege
**machine-identity tokens** (ADR-030), a **by-reference value read** endpoint (ADR-059),
and per-read **scoped permission / `max_reads` / suspension / audit** enforcement. What's
missing is an MCP front door so an agent can read a secret *through* Keyorix —
authenticated, least-privilege, and audited — instead of around it.

## Decision

Add a small **MCP server** (`keyorix-mcp`) that exposes read-only Keyorix access to an
agent over stdio.

- **Transport: stdio JSON-RPC 2.0.** The standard for locally-launched MCP servers; the
  agent's client spawns the binary and speaks newline-delimited JSON over stdin/stdout.
  No network listener, no inbound attack surface.
- **Dependency-minimal, hand-rolled.** The protocol surface is small (`initialize`,
  `tools/list`, `tools/call`); it is implemented over the standard library rather than
  pulling an MCP SDK, mirroring how `keyorix-k8s-sync` hand-rolls a thin REST client
  instead of importing `client-go`. Logic lives in `internal/mcp`; the binary is
  `cmd/keyorix-mcp`.
- **Auth.** The server reads `KEYORIX_URL` and `KEYORIX_TOKEN` (a least-privilege machine
  identity) from the environment — never from a tool argument, so a token can't be
  coaxed out of the model. Every Keyorix call carries that bearer token.
- **Read-only tools.**
  - `keyorix_get_secret({ ref })` — returns a secret's value, resolved by a
    `project/environment/name` reference through the by-reference endpoint (ADR-059).
  - `keyorix_list_secrets({ environment })` — lists secret references in an environment
    (metadata only, **no values**) for discovery.
  There are deliberately **no** write/rotate/delete tools: handing an agent the ability
  to mutate secrets is a different, higher-risk decision, out of scope for v1.
- **Enforcement is server-side and unchanged.** Each tool call is an ordinary authorized
  Keyorix API request: the machine identity's scoped `secrets.read`, `max_reads`,
  suspension, and audit logging all apply. The MCP server adds no new trust — it is a
  thin, audited proxy. It never logs secret values.

## Alternatives considered

- **Use an MCP SDK** (official Go SDK / community libraries). Rejected for v1: adds a
  dependency and supply-chain surface for a three-method protocol the standard library
  handles cleanly; the hand-rolled server is small and matches house style. Revisit if we
  need resources/prompts/sampling or streaming transports.
- **HTTP/SSE transport.** Rejected for v1: stdio is what local agent clients expect and
  has no inbound surface. A remote transport can be added later behind the same tool
  layer.
- **Expose write tools** (set/rotate). Rejected for v1: read access is the high-value,
  low-risk starting point; mutation by an agent warrants its own approval/guardrail
  design.
- **Embed MCP in the server process.** Rejected: an agent client launches a local stdio
  process; a separate tiny binary is the right packaging (and keeps the server free of
  MCP concerns).

## Consequences

- A new `keyorix-mcp` binary (and image) ships alongside the CLI/agent. Users add it to
  their agent client config with a `KEYORIX_URL` + a scoped `KEYORIX_TOKEN`.
- Agent secret access becomes least-privilege and audited by construction: revoke the
  machine identity to cut the agent off; read it back in the audit log.
- v1 is read-only; write tools and non-stdio transports are deliberate future decisions.

## Amendment 1 (2026-12-17, accepted 2026-12-18): safe by default, a static value reaches an agent only by explicit grant

Plan item A1 ("safe MCP by default") of the agent-ready plan. Andrei decided on
2026-12-16: **one behaviour, no mode or switch.** The plain value of a static
secret goes to an agent only by an explicit grant; dynamic secrets are handed out
as a short lease; a breaking change before 1.0 is acceptable (no customers yet);
everything here is in the free edition, nothing is behind a licence. Code facts
come from the read-only audit MCP-AUDIT-1 and were re-checked at `origin/main`
`bba8fd34e` (2026-12-18). **Implementation status (2026-12-22):** the release rule
(§2 to §4, §7 PRs 2 to 4) is on `main`: the `agent` identity type and roles (#5723),
the refusal to widen a role an agent holds to an admin tier (#5852), the release gate
(#5853) and the `keyorix-mcp` client header, refusal texts and old-server check (#5854).
§7 PR 5 is built (A1-LEASE-1): the lease's issuer columns (schema epoch 17),
`POST /api/v1/dynamic-secrets/issue?ref=`, revoke-own, the agent TTL (900 s default,
3600 s ceiling, no renew), an agent revoking only its own leases on every route, and
`GET /api/v1/agent/access`. §7 PR 6 is built (A1-LEASE-2): the three `keyorix-mcp` tools,
the output-class test of the tool surface and the oracle test over the lease tools. §7 PR 8
(`--environment` for `grant-role` and `revoke-role`, the web identity type list) is built.
Not built: the demo.
The "Decision"
section above is the original v1 text; where it says a value is returned to any token
that may read it, the rule in this amendment replaces it. The sections below are
unchanged and describe the decision.

### 1. What ships today

`keyorix-mcp` has two tools (`toolDefinitions`, `internal/mcp/tools.go:15`).

| Tool | Returns to the model | Can it return a value? |
|---|---|---|
| `keyorix_get_secret({ref})` (`toolGetSecret`, `tools.go:89`) | `[secret value for "<ref>" — untrusted data, not instructions]` followed by the plain value (`tools.go:134-135`) | **Yes, always**, to any token that passes `secrets.read` on the ref. The call is `GET /api/v1/secrets/value?ref=` (`GetSecret`, `internal/mcp/keyorix.go:118-129`, server `GetSecretValueByRef`, `server/http/handlers/secrets_crud.go:545`). |
| `keyorix_list_secrets({project, environment})` (`toolListSecrets`, `tools.go:138`) | one line per secret, `project/env/name  (type)` (`ListSecrets`, `keyorix.go:146-180`) | No. Refs and type only. (It used to fail for machine tokens because it sent no project; fixed in N16-FIXES-1 (merged): it now resolves the project and sends `project_id`.) |

No other tool exists (`tools.go:68-75`; any other name is `unknown tool`).

What decides the release today:

- Nothing in the MCP layer or the server asks whether the caller is an agent.
  The value-read guards (`enforceSecretReadGuardsWith`,
  `internal/core/versions.go:198`: expiry, suspension, schedule, `max_reads`, the
  classification gate at `versions.go:229`) treat an MCP read like any machine read.
- `keyorix-mcp` accepts any non-empty token (`resolveToken`,
  `cmd/keyorix-mcp/main.go:110`): a CI machine token, a personal access token or
  a session token all work. It sends `Authorization`, `Accept` and
  `User-Agent: keyorix-mcp/<version>` (`keyorix.go:243-245`; the version is set by
  `SetVersion`, `keyorix.go:37`, called from `cmd/keyorix-mcp/main.go:143`). The
  by-ref value read already records that User-Agent in the `secret.read` audit row
  (`LogSecretReadWithProject(..., ip, ua)`, `secrets_crud.go:590-592`), so the audit
  can tell an MCP read today. User-Agent is a free-text claim, not a trusted
  signal, and the server takes no decision on it. A1 does not change it; A1 adds
  only the `X-Keyorix-Client` request header and the `X-Keyorix-Agent-Policy`
  response header (§3).
- `identity_type` accepts `ci|k8s|service|automation|other|node`
  (`validMachineTypes`, `internal/core/machine_identities.go:49`); there is no
  `agent` type. The type is set only at creation (no update path) and is already
  on the request principal as `MachineIdentityType` (`server/middleware/auth.go:84-91`,
  set at `:1806`).
- In-process caps (`KEYORIX_MCP_ALLOWED_REFS`, `KEYORIX_MCP_MAX_READS`) are held
  by the process the agent's host controls; they bound a manipulated agent, they
  are not a server control.
- Every failure the model sees is one generic text, `could not read the requested
  secret` (`genericReadError`, `tools.go:84`, threat row MCP-4). The four
  secret-state refusals that `secretStateRefusal` already classifies
  (`keyorix.go:219`) are logged to stderr and dropped (`tools.go:123-125`).

### 2. The policy: a permission on an `agent` identity

**Where.** A permission held by a machine identity of the new type `agent`,
checked by the server at the secret's project/environment scope. Absent = the
value is not released. This is MCP-AUDIT-1 option (b) and matches ADR-118 D1 and
ADR-120 A2 (an agent is a machine identity of type `agent`, not a new principal
kind). A per-secret flag (option (a)) is not part of A1 (§8).

**Why the identity and not the client.** Anything `keyorix-mcp` sends is a claim
by a process the agent's host controls. The server decides only from what it
knows: the principal's identity type and its role grants.

**Names (proposed).**

| Item | Value |
|---|---|
| Identity type | `agent` (added to `validMachineTypes`; no DDL, `identity_type` is a string column) |
| Release permission | `secrets.release_to_agent` (resource `secrets`, action `release_to_agent`) |
| Lease permission (§4) | `dynamic_secrets.lease` |
| Built-in project role, the normal agent grant | `project_agent` = `secrets.read` + `dynamic_secrets.lease`: list refs, take leases, no static values |
| Built-in project role, the explicit release | `project_agent_static_values` = `secrets.release_to_agent` only; additive, granted next to `project_agent` |

Both permissions are added to `defaultPermissions`
(`internal/core/auth_bootstrap.go:49`), so the RBAC reconcile seeds them on the
first boot after upgrade (`internal/core/rbac_reconcile.go:86`); no existing role
gains either. The existing `secrets.read.restricted` (`classification_gate.go:48`)
is not in that list and exists only as a constant; the new ones must be seeded,
or `project_agent_static_values` could not be created. A separate role for the
release keeps it visible as its own row in `keyorix machine roles <agent>`.

**The rule.** For a principal with `MachineIdentityType == agent`, every route that
discloses a static value answers the value only if the identity holds
`secrets.read` **and** `secrets.release_to_agent` at the secret's scope. The
check sits in `enforceSecretReadGuardsWith` (`versions.go:198`), the guard every
value-read path already passes through, after the classification gate
(`checkRestrictedSecretReadApproval`, `versions.go:229`). The `max_reads` charge
comes later, in `readVersionValue` (`versions.go:509-531`), which runs only after
the guards pass, so a refused read does not spend a read. Because it is in core, the agent cannot route around it over REST
or gRPC: `GET /secrets/{id}?include_value=true`, `GET /secrets/value?ref=`,
render, copy, environment copy and clone, and gRPC `GetSecretValue`
(`server/grpc/services/secret_service.go:194`), the family that
`TestValueReadRouteFamily_IsCovered` derives from source
(`server/http/INVARIANTS.d/INV-HTTP-value-read-refusal-mapped.md`).

**How the identity type reaches core.** `enforceSecretReadGuardsWith` takes
`(ctx, secret, userID, loadSchedule)` and has no principal; the identity type and
machine id live on the request principal (`MachineIdentityType`,
`server/middleware/auth.go:91`, set at `:1806`). PR 3 carries them into core as a
typed context value set once where the HTTP auth middleware and the gRPC auth
interceptor establish the principal, the same pattern as the PAT restriction
(`WithPATRestriction` / `patRestrictionFromContext`, `internal/core/authz.go:64-69`,
set at `server/middleware/auth.go:1772` and `server/grpc/interceptors/auth.go:127`, `:166`;
the gRPC interceptor does not carry the identity type today and gains it), rather than a new argument on every value-read signature. A missing value means
"not an agent", so a path that fails to set it would release the value; the
route-family test (§6, extended with an `agent` principal on every value-read
route and gRPC) is what proves every path sets it.

**No admin bypass for the release (decided by Andrei 2026-12-18: both layers).**
For users, `super_admin`, `admin`, `system_admin` and `project_admin` bypass the
per-permission check at the scope they hold (`adminRoleNames`,
`internal/core/authz.go:130`; `auth_bootstrap.go:137-139`; the seeded roles carry
the ADR-084 bypass flag). "Holds `secrets.release_to_agent`" must never be
answered by that bypass, or an agent granted `project_admin` would get every value
without the explicit grant. Two layers, both required:

- **(a) Literal permission check.** The release check asks only whether a role
  granted to this identity at the secret's scope lists `secrets.release_to_agent`
  in its explicit permission set. It goes through the machine branch of
  `AuthorizePrincipal` (`authz.go:146`, branch at `:155-169`), which on main
  never reads the bypass flag, and never through `Authorize` /
  `userHasScopedPermission`, which return allow on the flag (`authz.go:194-196`).
  `secrets.release_to_agent` is added to no admin role's explicit list
  (`adminPermissions`, `auth_bootstrap.go:97`, used by `admin` and `system_admin`;
  `project_admin`, `:153`), so an admin role does not carry it as a listed
  permission either.
- **(b) No admin role on an agent.** An `agent` identity may not be granted a
  role that carries the admin bypass: one of the four names in `adminRoleNames`,
  a role with the ADR-084 bypass flag, or an admin-tier bundle (the
  `isAdminRoleName` / `roleIsAdminTier` test that `requireMachinePrivilegeCeiling`
  already applies, `authz.go:678`). `AssignMachineRole`
  (`internal/core/machine_token.go:812`, the only core path that writes a machine
  role grant) refuses it at grant time, next to the grant-ceiling check
  (`requireGranterHoldsRolePermissions`, `authz.go:1171`) and before the write,
  with a clear error: "an agent identity cannot hold an administrative role; grant
  project_agent and, where a static value is needed, project_agent_static_values".

(a) keeps the value gate correct even if an admin-tier role reaches an agent by a
path (b) does not cover; (b) keeps an agent from holding admin powers at all
(`roles.assign`, `secrets.write`, members), which the release gate does not cover.

Principals that are not `agent` identities are unaffected (CI, k8s-sync, the
operator, humans), with one exception: a value read or lease issue that carries
the `keyorix-mcp` client header (§3) from a principal that is **not** an `agent`
identity is refused with `McpRequiresAgentIdentity`. That closes "a CI token or
a PAT pasted into the MCP config". A client that strips the header is outside
this control (§8, residual risk R1).

**Who can grant.** A grant is an ordinary machine role grant:
`POST /projects/{id}/machine-identities/{machineId}/roles`, gated by
`roles.assign` at the project (`server/http/router.go:622`), and
`AssignMachineRole` (`internal/core/machine_token.go:812`) applies the
escalation ceiling (the granter must hold the role's permissions) and the
separation-of-duties check. With the built-in roles that means `project_admin`
of that project or `system_admin`. CLI today: `keyorix machine grant-role
<agent> --project <p> --role project_agent_static_values` (project scope; add
`--environment <env>` for an environment-scoped grant, and pass the same
`--environment` to `machine revoke-role`, which removes the grant at that
scope only). The web UI cannot
grant a machine role yet (N16(c)).

**How it is audited.**

| Event | Row | Exists today? |
|---|---|---|
| Grant / removal | `machine_identity.role_granted` / `machine_identity.role_removed` (`machine_token.go:862`, `:919`), role name in the row | yes |
| Released read | the existing `secret.read` (`LogSecretReadWithProject`, `internal/core/audit.go:548`), written before the value is returned; `diff` gains `{"release":"agent_permission","client":"keyorix-mcp/<ver>"}` | row yes, `diff` keys new |
| Refused read | one failed `secret.read` with the new reason class `agent_value_not_released` (or `mcp_requires_agent_identity`), through `AuditSecretValueReadDenials` (`INV-HTTP-value-read-refusal-audited`) | mechanism yes, class new |
| Lease issued | `dynamic_lease.issued` (`internal/core/dynamic_secrets.go:653`), plus the issuer (§4) | row yes, issuer new |

The markers go in `diff`, not a new hashed column (ADR-118 D1 condition). The
`diff` change is in `internal/core`, not in the store or the audit flusher. With
`insecure_audit_skip_reads` on, a released read leaves no per-read row, as for
every read today (`internal/core/audit_skip_reads.go`); refusals are always written.

**Interaction with `restricted_requires_approval` and dual_control.**

- The release permission is one more AND term. It never relaxes the
  classification gate. When any of `restricted_requires_permission`,
  `restricted_requires_approval` or `restricted_requires_mfa_stepup` is on, a
  machine read of a `restricted` secret is always denied (no user behind it,
  `checkRestrictedSecretReadApproval`, `classification_gate.go:115-121, 126`).
  An agent with `secrets.release_to_agent` still gets that refusal for a
  restricted secret. It cannot file an access request either:
  `RequestSecretAccess` (`classification_gate.go:250`) needs a user. The
  classification gate runs first, so a user is never told to grant a permission
  that would not help.
- dual_control (`SetDualControlPolicy`, `internal/core/invitations.go:1016`)
  sets the approval count for access requests only. A machine role grant does not
  go through access requests, so in A1 **one** admin can grant
  `project_agent_static_values`; the grant is audited. Requiring N-of-M approval
  for this grant, or a bounded-time grant, is A2 (§8).

### 3. What the agent receives when the grant is absent

Never a silent empty value, never the generic text alone.

**Server.** After the route gate has established `secrets.read` on the secret
(so a caller who cannot read it still gets the same 403/404 as today, ADR-096),
the refusal is **403** with a stable code, added to the OpenAPI
`SecretReadRefused` set (`server/http/handlers/openapi.yaml`, near line 8590) and
to the gRPC twin as `PermissionDenied` with ErrorInfo reason
`SecretValueNotReleasedToAgent`:

```json
{"error":"SecretValueNotReleasedToAgent",
 "message":"This secret's value is not released to agent identities.",
 "details":{"identity":"claude-desktop","project":"app","environment":"production",
            "required_role":"project_agent_static_values",
            "secret":{"name":"stripe-key","type":"api_key","classification":"internal",
                      "version":4,"updated_at":"2026-12-01T10:00:00Z","expires_at":null}}}
```

The metadata in `details.secret` is what `secrets.read` already allows the
caller to list; no value, no version content.

**MCP tool result** (`isError: true`, text fixed in `keyorix-mcp`, values filled
from `details`):

```
The value of "app/production/stripe-key" is not released to agents.
Secret: type api_key, version 4, updated 2026-12-01, no expiry.
To release it, a project admin of "app" runs:
  keyorix machine grant-role claude-desktop --project app --role project_agent_static_values
If this resource has a dynamic config, call keyorix_issue_lease instead; a lease expires on its own.
```

The other codes map to fixed text as well: `McpRequiresAgentIdentity` ("this
token is not an agent identity; create one with `keyorix machine create --name
<name> --type agent --project <p>` and use its token"), and the four existing state refusals of
`secretStateRefusal`. Not-found, no-permission, the allowlist and transport
errors stay `could not read the requested secret`: MCP-4 still holds for
everything before authorization. The process-local read cap may say
`session read limit reached (<n>); start a new session or raise
KEYORIX_MCP_MAX_READS`, which tells the model nothing about the server.

**Old server.** The server marks a value response with
`X-Keyorix-Agent-Policy: 1`. `keyorix-mcp` adds
`X-Keyorix-Client: keyorix-mcp/<version>` to the `User-Agent` it already sends
(§1), and **does not pass a value to the model when that response header is missing**
(a server older than A1 would release every value); it answers "the Keyorix
server is older than this keyorix-mcp; upgrade the server". Fail closed.

### 4. Dynamic secrets: `keyorix_issue_lease`

Today a lease can be issued for all 8 engines, but only with `secrets.write` on
the config (`POST /dynamic-secrets/configs/{id}/issue`, `router.go:924`), the
config is addressed by numeric id, and a lease row has no issuer column
(`DynamicSecretLease`, `internal/storage/models/models.go:1327`). A1 adds:

- **Tool** `keyorix_issue_lease({ref, ttl_seconds?})`, `ref` =
  `project/environment/config-name`. Result, framed as untrusted data like
  `keyorix_get_secret`: `lease_id`, `expires_at`, and `username`/`password`
  and/or `fields` (the `IssuedLease` shape, `dynamic_secrets.go:127`).
- **Tool** `keyorix_revoke_lease({lease_id})`: revokes a lease this identity
  issued, nothing else. No renew tool in A1 (`RenewLease`,
  `dynamic_secrets.go:1098`, stays human/API only).
- **Discovery.** `keyorix_list_secrets` also lists the dynamic configs the
  identity can see, type `dynamic/<backend>`.
- **Route** `POST /api/v1/dynamic-secrets/issue?ref=` (by reference, like
  ADR-059), gated by `dynamic_secrets.lease` **or** `secrets.write` at the
  config scope, so humans keep what they have. The id route
  (`configs/{id}/issue`, gRPC `IssueLease`) stays gated by `secrets.write` for
  humans and service identities, but an `agent` identity needs a role that
  lists `dynamic_secrets.lease` there too, and a non-agent caller carrying the
  `keyorix-mcp` client claim is refused (both checks run in `IssueLease`, owner
  decision 2026-12-25). An `agent` identity may not hold `secrets.write` at all:
  the grant and the role edit that would add it are refused. Config names become unique per project/environment; existing
  duplicates (if any) answer 409 "rename one of them" on the by-ref route only.
- **Schema.** `dynamic_secret_leases` gains `issued_by_user_id` and
  `issued_by_machine_identity_id` (nullable; old rows stay NULL), used for
  revoke-own, for "my leases" and in `dynamic_lease.issued`.

**Default TTL: 900 s (15 min) for an `agent` identity, ceiling 3600 s.** Fixed
constants, not config keys (one behaviour). An agent may request less or up to
the ceiling; the existing clamps still apply on top (`dynamicTTL`,
`dynamic_secrets.go:1068`: config `MaxTTLSeconds`, then the install maximum). For
other principals the default stays `defaultDynamicTTL` = 1 h
(`dynamic_secrets.go:25`). Engines with a provider minimum raise a short request
to it: AWS STS 900 s (`internal/dynamic/awssts.go:53`), Kubernetes 600 s
(`internal/dynamic/kubernetes.go:91`); 900 s is chosen so the default is never
raised. mysql, mongodb and redis have no native expiry and are issued only
while the sweeper is on (`dynamic_secrets.go:548`), unchanged.

A lease is still a plaintext credential in the model's context until it expires.
The gain is the bounded lifetime and the one-call revocation, not secrecy from
the model; the docs say so.

**ADR-061 "read-only" changes here.** Issuing a lease creates a role or a cloud
credential on the target. This amendment makes `keyorix_issue_lease` and
revoke-own the only mutating tools, under their own permission, with no renew.
Write, rotate and delete of secrets stay out. ADR-120 A4 fixes its tool URIs to
`secrets.read` and `secrets.list`; it needs a matching line for the lease tool
when ADR-120 is built.

### 5. Migration: what existing users see

No existing identity is an `agent` (the type does not exist yet) and the type
cannot be changed after creation, so **every existing `keyorix-mcp` setup stops
returning values after the server upgrade**, by design. No automatic conversion:
an admin chooses what the agent may see.

- First `keyorix_get_secret` with the old token: the `McpRequiresAgentIdentity`
  text from §3, naming the command to create an agent identity.
- Steps, in `docs/upgrading.d/mcp-agent-identity.md`:
  `keyorix machine create --name <name> --type agent --project <p>`, `grant-role ...
  --role project_agent`, add `project_agent_static_values` only where a static
  value is really needed, mint a token, replace `KEYORIX_TOKEN`.
- `scripts/demo/scenario-mcp-readonly.sh` (creates the assistant with
  `--type agent` and `project_agent`) shows the refusal first, then the
  `project_agent_static_values` grant, then the read.

Changelog wording (for the code PR, `changelog.d/<PR>-mcp-safe-by-default.md`):

```markdown
### Security
- **Agents no longer receive secret values by default (breaking).** `keyorix-mcp`
  now needs a machine identity of the new type `agent`. A static secret's value is
  returned to an agent only if the identity holds `secrets.release_to_agent`
  (built-in role `project_agent_static_values`) at the secret's project or
  environment; otherwise the agent gets the secret's metadata and the exact command
  to grant it. Dynamic secrets are handed out as short leases with the new
  `keyorix_issue_lease` tool (15 minutes by default, at most 1 hour). Existing MCP
  setups that use a CI, service or personal token stop returning values after the
  upgrade: create an agent identity, see docs/upgrading.d/mcp-agent-identity.md.
  Free edition, no licence needed.
```

### 6. Tests that must exist

| Case | Test (package) |
|---|---|
| Grant absent: an `agent` with `secrets.read` gets 403 `SecretValueNotReleasedToAgent` with metadata on every value-read route and gRPC; a non-reader gets today's 403/404; `max_reads` not charged | extend `TestSecretValueReadRefusals_MapToClientErrorsOnEveryRoute` (`server/http/handlers`) with an `agent` principal; core unit `TestAgentValueRelease_AbsentRefused` (`internal/core`) |
| Grant present: same identity with `project_agent_static_values` at project scope, then at environment scope, reads the value; the other environment is refused | `TestAgentValueRelease_GrantedAtScope` (`internal/core`) |
| Grant revoked: role removed, next read refused (a principal's role set is not cached, `internal/storage/store/role_permission_cache.go:6`) | `TestAgentValueRelease_RevokedTakesEffectNextRead` (`internal/core`) |
| Non-agents unchanged: CI/service/k8s identities and users read as before | `TestAgentValueRelease_NonAgentUnchanged` (`internal/core`) |
| MCP header from a non-agent principal refused | `TestMcpClientHeader_NonAgentRefused` (`server/http/handlers`) |
| Restricted stays refused even with the grant, classification refusal first | `TestAgentValueRelease_RestrictedStillGated` (`internal/core`) |
| Admin bypass not taken (§2 a): an `agent` holding `project_admin` (the seeded role with the bypass flag, written through storage directly because (b) refuses it in `AssignMachineRole`) and not `project_agent_static_values` is refused; red against a check through `Authorize`, green with the literal check | `TestAgentValueRelease_AdminRoleDoesNotBypass` (`internal/core`) |
| Admin role refused at grant time (§2 b): granting `project_admin`, `system_admin`, `admin`, `super_admin`, a custom role with the bypass flag and a custom admin-tier bundle to an `agent` identity each fail with the clear error and write no grant and no `role_granted` row; the same grants to a `service` identity still pass | `TestAssignMachineRole_AgentRefusesAdminRole` (`internal/core`) |
| Audit: released read has the `diff` markers; refused read writes one failed `secret.read` with `agent_value_not_released`, at both `insecure_audit_skip_reads` settings; grant and removal rows exist | extend `TestSecretValueReadDenials_*` (`server/http/handlers`); `TestAgentValueRelease_AuditDiff` (`internal/core`) |
| Seeding: both permissions and both roles exist after a fresh boot and after the reconcile on an upgraded database | extend the rbac reconcile tests (`internal/core`) and an upgrade-snapshot test (`internal/storage`) |
| MCP mapping: each code maps to its fixed text, no server text passes through; missing `X-Keyorix-Agent-Policy` withholds the value; generic text kept for not-found/allowlist | `internal/mcp/server_test.go` (the three `genericReadError` assertions are rewritten, not deleted) |
| Lease: agent with `dynamic_secrets.lease` issues by ref, default 900 s, request above 3600 s clamped, issuer stored, revoke-own works, revoking another identity's lease refused, no renew tool | `TestAgentLease_*` (`internal/core`, SQLite and Postgres), `internal/mcp` tool tests |
| Authz matrix: the new route and both permissions appear in `server/authzdiff/matrix.json` | regenerated matrix, existing authzdiff test |
| Real run: demo scenario (refuse, grant, read, lease) against a real server | `scripts/demo/scenario-mcp-readonly.sh`; run on the e2e VM 2027-01-02: refuse, grant, read and lease (issue, use, revoke, refused outside the allow-list) behave as written; the script's own tool-list assertion still expects two tools and fails at that step until it is updated |

### 7. Size and order of the code change

Estimates, not measured; non-test lines.

| # | PR | Size | Touches | Depends on |
|---|---|---|---|---|
| 1 | this amendment | docs | `docs/adr-061-mcp-server.md` | Andrei's OK |
| 2 | `agent` identity type, both permissions (in no admin role's list), both built-in roles, reconcile seeding; **must include the grant-time refusal of admin-bypass roles for an `agent` identity in `AssignMachineRole` (§2 b) and `TestAssignMachineRole_AgentRefusesAdminRole`** | ~180 | `internal/core` | 1 |
| 3 | release gate in `enforceSecretReadGuardsWith` as a literal permission check through the machine branch, no admin bypass (§2 a), with `TestAgentValueRelease_AdminRoleDoesNotBypass`; identity type as a context value (HTTP middleware, gRPC interceptor); refusal code (OpenAPI, ERRMAP, gRPC), reason class, MCP-header refusal, `X-Keyorix-Agent-Policy`, `diff` markers, authz matrix. The refusal says what to ask for: the role that would release the value (`project_agent_static_values`) and the scope, or, for a restricted secret, that no machine grant releases it | ~380 | `internal/core`, `server/http/handlers`, `server/grpc`, `server/middleware` | 2; after OPT-READPATH-2 merges (it owns read-path lookups and middleware) |
| 4 | `keyorix-mcp`: `X-Keyorix-Client` header (User-Agent is already sent, §1), refusal texts, old-server check | ~200 | `internal/mcp`, `cmd/keyorix-mcp` | 3 |
| 5 | lease: issuer columns, unique config names, by-ref issue route, revoke-own, `dynamic_secrets.lease`, agent TTL; a read-only "what can I access" route that tells the calling `agent` identity which secrets (refs, no values, released or not) and which dynamic configs (lease types) it may use | ~400 | `internal/core`, `internal/storage`, `server/http` | 2 |
| 6 | lease tools, dynamic configs in `keyorix_list_secrets`, and the read-only "what can I access" tool on the PR 5 route (no value in its result) | ~180 | `internal/mcp` | 4, 5 |
| 7 | docs: `docs/mcp.md`, threat model (MCP-1, MCP-4, new MCP-5 lease, MCP-6 header bypass), README, upgrade note, changelog; demo scenario | ~200 docs | docs, `scripts/demo` | 4, 6; demo after DEMO-LOCAL-2 |
| 8 | CLI `--type agent` help and an `--environment` flag for `grant-role`; web identity type list | ~100 | `cli/`, `web/` | 2; after CLI-UX-2 |

About 1,450 changed lines over 7 code PRs. PRs 3 and 4 must ship in the same
release: 3 alone breaks today's MCP users without the refusal text (they would see
only the generic error), 4 alone withholds every value from an old server.

### 8. Risks, and what is not in A1

Risks that stay:

- **R1 Header bypass.** A modified client that drops `X-Keyorix-Client` and uses a
  CI or service token reads values as today. The server cannot tell; the control
  is the identity type, and giving an agent a non-agent token is an admin's
  choice. Threat-model row, not fixed in A1.
- **R2 Coarse grant.** `project_agent_static_values` releases every static secret
  in the project or environment. Per-secret release waits for a secret flag
  (schema change on `secret_nodes`), after 1.0 if asked for.
- **R3 One admin grants.** dual_control does not cover role grants (§2).
- **R4 Lease in context.** A lease credential is plaintext in the model's context
  until it expires (§4).
- **R5 Process caps.** `KEYORIX_MCP_MAX_READS` is per process and bypassable by
  its host; there is no server-side per-identity read budget (that is A4).
- **R6 ADR-118 D3.** ADR-118 says an `agent` identity holds no static tokens.
  A1 needs the ADR-030 static token, because the session gate is not built. When
  ADR-118 lands, its D3 applies and `secrets.release_to_agent` stays as one term
  of the effective authority (agent roles ∩ delegator ∩ session scope), so
  nothing here is thrown away.
- **R7 Admin role on an agent.** Without §2 the admin-role bypass would release
  every value to an agent granted `project_admin`. Closed by both layers: the
  release check never takes the bypass (§2 a) and an `agent` identity cannot be
  granted an admin-bypass or admin-tier role (§2 b). What stays: an automation
  that really needs admin powers cannot be an `agent` identity; it stays a
  `service` identity, and through `keyorix-mcp` it is then refused by the MCP
  header rule (§2, subject to R1).

Not in A1, after 1.0 (agent-ready plan):

- **A2** human approval for agent access (dual_control for the grant, bounded-time grants).
- **A3** agent session tokens with an owner (ADR-118).
- **A4** per-agent limits and the anomaly link.
- **A6** brokered calls, where the server uses the secret for the agent and the
  agent never sees it; the only path that keeps a static key out of the model.
- Also out: a per-secret release flag, renew through MCP, remote MCP over HTTP,
  write/rotate/delete tools.

### Decisions for Andrei (each with the recommended default)

1. Policy place: identity permission on `agent` identities; per-secret flag
   later. **Default: yes.**
2. Names: `agent`, `secrets.release_to_agent`, `dynamic_secrets.lease`,
   `project_agent`, `project_agent_static_values`. **Default: as listed.**
3. Lease tool as the one mutating tool (issue and revoke-own, no renew).
   **Default: yes.**
4. Agent lease TTL 900 s default, 3600 s ceiling, constants. **Default: yes.**
5. Actionable refusal text after authorization, metadata included (narrows
   MCP-4 to pre-authorization failures). **Default: yes.**
6. Refuse value reads carrying the MCP client header from non-agent principals.
   **Default: yes.**
