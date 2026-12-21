# Vault policy import: a policy-evaluation oracle (VAULTDIFF-1)

Status: harness built, never run against a real server (that needs the owner's go, see
[vault-diff-runbook.md](vault-diff-runbook.md)). Code: `migrate/internal/vaultdiff` (generator,
evaluator interface, two evaluators) and `migrate/internal/accessplan/vaultdiff_*_test.go`
(differential, fuzz target). The package lives in the `migrate` module, not in
`internal/fuzzutil`: `migrate` is its own Go module, tests run with `GOWORK=off`, and it
cannot import the root module's `internal/` packages.

## The claim and what checks it today

The migration claim (ADR-114): *a migrated Keyorix grant never lets a principal do something its
Vault policy set did not*. Today it is checked against our own description of Vault:

| Check | Reference it compares against | Where |
|---|---|---|
| Hand cases | the author's reading of Vault | `scope_widening_test.go`, `policies_test.go`, `policy_edge_test.go` |
| SMT subset check | `vaultsmt.py` rules written from the Vault docs | `docs/formal/smt/` (`smt_model_export_test.go` feeds it) |
| `realequiv_test.go` / `realshape_vaultreal_test.go` | a real Vault, on a few seeded policies, hand-picked paths | build-tagged, hand-written probes |

All three share one author's model of Vault's ACL semantics. A mistake in that model (deny
precedence, how `+` and `*` rank, what `deny` does to other capabilities in a stanza) is invisible
to them. The oracle here is the product itself, asked about generated policies.

## What a policy-evaluation oracle can say

Vault and OpenBao expose `POST sys/capabilities` (token + paths) and `sys/capabilities-self`.
For one token (here: a token holding exactly the policy set `S`, `no_default_policy`) and a path
`P` the answer is a list drawn from:

`create`, `read`, `update`, `delete`, `list`, `sudo`, `patch` (newer versions), `deny`, and `root`
(root tokens only; the harness never queries one).

What the answer encodes:

- **Which stanza applies.** The ACL picks ONE stanza per path, not a union over every match: an
  exact path beats any glob or `+` path; otherwise the highest-priority wildcard stanza wins
  (first wildcard later in the path, then not ending in `*`, then fewer `+` segments, then longer,
  then lexicographically larger; Vault documentation, "Priority matching"). A less specific
  stanza that also matches is shadowed, so its capabilities do not apply.
- **Same path in several policies.** Capabilities are unioned, except that `deny` in any of them
  makes the result `["deny"]`.
- **`deny` is absolute and local to the selected stanza.** A stanza listing `deny` yields only
  `deny`, whatever else it lists (sudo included). A deny stanza that is *shadowed* by a more
  specific allow stanza does not deny: precedence is by specificity, not by deny-wins.
- **Globs.** A trailing `*` is a prefix match (`secret/data/a*` matches `secret/data/a`,
  `secret/data/ab/c`). `*` anywhere else is literal.
- **Segment wildcard.** `+` as a whole segment matches exactly one segment.
- **Templated paths** (`{{identity.entity.name}}`) resolve per entity. A token without an entity
  does not get the stanza, so the harness treats them as never matching.
- **`list`** is checked on the path with a trailing slash; the generator queries plain paths, so
  `list` answers are only compared on the exact `P`.

What it cannot say: fine-grained stanza options (`allowed_parameters`, wrapping TTLs; the
capability list is the same with or without them), Sentinel, identity-group policies, response
wrapping, KV v2 `metadata/` vs `data/` semantics beyond the path text, anything that depends on
Keyorix state (the mapper's project/environment names).

## How an answer maps to our access plan

`accessplan.BuildPolicyItems` turns the attached policy set of one role into `Create` items, each
`(project, environment, permissions)`. A Keyorix grant covers every secret of its scope. So for a
probe path `P` that the default convention routes to scope `(p, e)`:

| Keyorix permission | Vault capability required at `P` | Notes |
|---|---|---|
| `secrets.read` | `read` | |
| `secrets.write` | `create` or `update` | |
| `secrets.delete` | `delete` | |

`deny`/`root` in the answer: `deny` is "none of the above". The cell *(P, permission)* is then:

- **WIDENS**: some `Create` item covers `P` (same project, environment equal or 0) and holds the
  permission, but the oracle's answer does not allow it. This is the failure.
- **NARROWS**: the oracle allows the permission at `P` and no `Create` item covers it. Expected and
  by design (`Unmappable` items, `list` and `sudo` never map, partial scopes, templated paths).
  Reported, never a failure.
- **EQUAL**: both or neither.

A policy-set verdict is WIDENS if any cell widens, else NARROWS if any cell narrows, else EQUAL.
Probe paths the default convention cannot route to a known project are never covered by a grant,
so they can only narrow.

## What this oracle does NOT verify

- Anything outside the fixed fixture: two projects, three environments, two KV mounts, default
  convention only (no `--path-map`, no cross-mount listing). Override handling stays with the
  hand tests and the SMT cases.
- Capabilities `list`, `sudo`, `patch`: they never map, so no cell compares them.
- The *implied* access of `secrets.read` (names, version metadata): documented residual.
- Keyorix-side enforcement (RBAC, apply): this is the plan, not the applied roles.
- Whether the in-repo evaluator is right: it is written from the same documentation as
  `vaultsmt.py`. It only tests the harness; with `VAULT_ADDR` set the real server is the
  reference, and its disagreements with the in-repo evaluator are themselves worth reading
  (they are findings against *our* model of Vault).
- Server version drift: the answer is the version under test.
- The wire format of the real client was exercised only against an in-process fake that speaks
  the shapes in Vault's API documentation, not against a real server.

## Findings so far

Against the in-repo evaluator only (not yet confirmed by a real server).

**CANDIDATE (TODO-ISSUE): a broad read glob shadowed by a more specific non-deny stanza is
migrated as if the shadowing stanza were absent.** Policy set:

```hcl
path "secret/data/team-a/*"        { capabilities = ["read"] }
path "secret/data/team-a/prod/db2" { capabilities = ["create"] }
```

Vault evaluates `secret/data/team-a/prod/db2` against the exact stanza only, so the answer is
`["create"]` and a read is refused. `BuildPolicyItems` proposes a project-wide `secrets.read`
for the first stanza (`Create`, team-a, every environment); the second stanza is `Unmappable`
(narrower than scope), and only deny stanzas enter the deny-overlap check. The migrated grant
therefore reads a secret Vault denies. Replayed three times, deterministic
(`TestVaultDiff_QuarantinedShadowWidening`). Reachability: `plan-access` / `apply-access`
(`migrate/cmd/vaultaccess_shared.go` -> `accessplan.Build` -> `BuildPolicyItems`) feed it a
role's attached policies read from Vault; the shape needs a role whose policies contain such a
pair (a deliberate carve-out written without `deny`), so it is rare but not exotic. Proposed fix
(issue-ready, not applied): treat every non-deny stanza that is more specific than an allow
stanza and overlaps it, but does not grant the same capability, like a deny in
`overlapsAnyDeny` (and make the corresponding SMT case). Red proof for the harness itself: a
throwaway overlay that disables the deny-overlap check turns the differential red (see the
report), and `TestVaultDiff_PlantedWideningIsKilled` plants three bugs in a wrapper.
