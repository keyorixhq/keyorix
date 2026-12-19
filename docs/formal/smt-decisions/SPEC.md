# Authorisation decision functions: independent specification

This is the specification the solver encodes (`smtdec.py`) and the Go reference in
`internal/core/smt_decision_differential_test.go` implements. It was written from the
ADRs, the threat model, the invariants and the type/field doc comments before any of
the function bodies were read. Each rule carries its source. A behaviour no source
states is a question (section Q): it is not encoded. Witnesses that touch a question
are replayed and their Go verdict is recorded, but it is not compared with an expected
verdict.

Notation: a scope is `{P, E}` (project, environment); 0 is the global/unspecified
sentinel. A request is (permission string, target scope).

## A. PAT restriction: `PATRestriction.Allows(permission, scope)`

| Id | Rule | Source |
|---|---|---|
| A1 | An empty permission list does not filter on permissions; the restriction still applies its project and environment dimensions. | ADR-042 Decision "Empty/null = inherit the owner's full set"; `PATRestriction.Permissions` doc |
| A2 | A non-empty list is exhaustive: a permission is allowed only if some entry matches it. | ADR-042 "permission allowlist"; `Permissions` doc "exhaustive allowlist" |
| A3 | Entry `*` matches every permission. Entry equal to the permission matches it. | ADR-042 "the catch-all `*`", "an exact permission" |
| A4 | Entry `X.*` (X non-empty, no `*` in X) is a prefix wildcard: it matches a permission that starts with `X.` and has at least one character after the dot. | ADR-042 "a prefix wildcard (`secrets.*`)" |
| A5 | `ProjectID` ≠ 0: allowed only if the target project equals it; a global target (project 0) is denied. | ADR-042 Model `ProjectScope`; `ProjectID` doc |
| A6 | `EnvironmentID` ≠ 0: allowed only if the target environment equals it; environment 0 (project-level or global) is denied. | ADR-042 Addendum "per-environment confinement"; `EnvironmentID` doc |
| A7 | The three dimensions are a conjunction: every non-zero dimension must pass. | ADR-042 "a filter that only ever narrows"; "Composes" in ADR-066 |

## D. Scopes column: `DecodePATScopes(raw)`

| Id | Rule | Source |
|---|---|---|
| D1 | The exact empty column `""` means unrestricted (nil). | INV-CORE-pat-scopes-column-fails-closed |
| D2 | A column that is not exactly `""` and does not name at least one scope (whitespace only, unparseable JSON, `null`, `[]`, a blank entry) decodes to the corrupted sentinel. | same invariant; commit 628771e38 |
| D3 | A JSON list of non-blank strings, padded with whitespace or not, decodes to that list. | same invariant "`encoding/json` still accepts a real allowlist padded with whitespace" |
| D4 | The corrupted sentinel grants nothing: with it, no permission at any scope is allowed. | same invariant "decodes to the `PATScopeCorrupted` sentinel, which grants nothing" |

## B. Network allow-list: `IPInCIDRs(ip, cidrs)`, `ParseAllowlistCIDR(entry)`

Addresses are 128-bit. An IPv4 address a.b.c.d is the IPv4-mapped address `::ffff:a.b.c.d`
(RFC 4291 §2.5.5.2); the mapped range `::ffff:0:0/96` is "the IPv4 family".

| Id | Rule | Source |
|---|---|---|
| B1 | `IPInCIDRs` is true only if the source parses and lies in at least one entry that parses. An unparseable source, an empty list, or a list with no parseable entry gives false. | ADR-066 "fails closed: an undeterminable or unparseable source IP is denied"; `IPInCIDRs` doc |
| B2 | A malformed entry admits nothing; the other entries still decide. | `IPInCIDRs` doc "a malformed CIDR yields false"; INV-CORE-token-cidr-column-fails-closed "refused, never reinterpreted" |
| B3 | An IPv4 entry `a.b.c.d/k` (0 ≤ k ≤ 32) admits exactly the IPv4 addresses whose first k bits equal those of a.b.c.d; host bits in the entry are ignored. | ADR-066; RFC 4632 §3.1 |
| B4 | An IPv6 entry `x/k` (0 ≤ k ≤ 128) whose address is not IPv4-mapped admits exactly the non-IPv4-family addresses whose first k bits equal those of x. It admits no IPv4 client. | ADR-066; `ParseAllowlistCIDR` doc "as ::/8, admitted no IPv4 client"; commit 32c81d92b |
| B5 | The stored entry `::ffff:a.b.c.d/32` (exactly this shape) is the IPv4 host a.b.c.d. | `ParseAllowlistCIDR` doc; INV-CORE-token-cidr-column-fails-closed; commit ee070d561 |
| B6 | Any other stored IPv4-mapped entry with a prefix below 96 is refused (admits nothing). | same sources |
| B7 | A mapped entry `::ffff:a.b.c.d/N` with 96 ≤ N ≤ 128 is the IPv4 network a.b.c.d/(N−96). | `ParseAllowlistCIDR` doc "from 96 up ... kept"; RFC 4291 §2.5.5.2 |
| B8 | A prefix length outside 0..32 (IPv4) or 0..128 (IPv6), a missing or non-numeric length, or an unparseable address is malformed. | ADR-066 "CIDRs are validated"; RFC 4632, RFC 4291 §2.3 |
| B9 | A source written as an IPv4-mapped IPv6 address is the IPv4 address. | RFC 4291 §2.5.5.2; issue #4520 ("the intended proxy" 1.2.3.4 written as `::ffff:1.2.3.4`) |

## N. New entries: `NormalizeIPv4MappedCIDR(entry)`

| Id | Rule | Source |
|---|---|---|
| N1 | A mapped entry with a prefix of 32 or less becomes the IPv4 network a.b.c.d/N. | `NormalizeIPv4MappedCIDR` doc; INV-CORE-token-cidr-column-fails-closed |
| N2 | A mapped entry with a prefix from 33 to 95 is refused. | same; commit ee070d561 |
| N3 | Every other entry is kept as written. | `NormalizeIPv4MappedCIDR` doc |

## C. RBAC decision: `AuthorizePrincipal(ctx, "user", id, permission, scope)`

| Id | Rule | Source |
|---|---|---|
| C1 | A grant at `{GP, GE}` covers target `{P, E}` iff (GP = 0 or GP = P) and (GE = 0 or GE = E). | `rules.Scope` doc; architecture.md §5 |
| C2 | A user's roles at a target: their direct grants that cover it, plus the grants of each group they belong to that cover it, where the membership's project is 0 or the target's project. | `models.UserGroup.ProjectID` doc |
| C3 | An expired grant (user or group) does not count. | `models.UserRole.ExpiresAt` doc, `GroupRole.ExpiresAt` |
| C4 | No roles: deny. | INV-CORE-role-decision-one-read |
| C5 | A user role set containing a role with the structural permission-check override flag allows any permission; a machine never gets the override. | ADR-084; INV-CORE-role-decision-one-read; `AuthorizePrincipal` doc |
| C6 | Otherwise allow iff some role in the set carries the permission by name. | INV-CORE-role-decision-one-read; threat model AUTHZ |
| C7 | A PAT restriction on the context is applied first, before role resolution and before the override: if it does not allow the request (A1–A7, D4), deny. | ADR-042 Decision: the restriction is applied first, before role resolution and the admin override flag |

## Universal properties (encoding, z3)

| Id | Property, stated as UNSAT of its negation | Rules |
|---|---|---|
| P-a | For every world, permission and scope: allowed with a restriction ⇒ allowed for the owner without it. | C7, A1–A7 |
| P-b | For every world and scope: if no non-expired grant (direct, or through a valid membership) covers the scope, nothing is allowed. With a restriction this follows from P-a. | C1–C4 |
| P-c | Widening one grant's scope (GP → 0 or GE → 0) never removes an allowed request. | C1 |
| P-d | For every entry and address: if the entry admits the address, the address lies in the entry's prefix. | B3–B7 |

## Q. Open questions (not encoded; witnesses replayed and recorded only)

| Id | Question | Why it is open |
|---|---|---|
| Q1 | Does `secrets.*` match the bare permission `secrets`, or `secrets.` (empty suffix)? | ADR-042 says "prefix wildcard" only. |
| Q2 | Other `*` shapes (`secrets*`, `*.read`, `a.*.b`, `**`): literal entries, wildcards, or invalid? | Not described anywhere. |
| Q3 | Does the corrupted sentinel's own text, used as a permission name, match it? | D4 says "grants nothing", but no real permission has that name. |
| Q4 | Is a stored bare IP (no `/k`) an entry? | ADR-066 normalises at creation; the stored form is not described. |
| Q5 | Leading zeros or surrounding whitespace in an address or an entry. | Not described. |
| Q6 | Does a role permission entry support wildcards? | No ADR describes role permission wildcards; the world uses exact names only. |
| Q7 | Does a grant at a deleted or nonexistent project or environment, or through a deleted group, still count? | No ADR states it; the worlds use live projects, environments and groups only. |
