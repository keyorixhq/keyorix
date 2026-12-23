# Policy evaluation laws (KPOLMONO-1)

Status: the laws, the reference evaluator and the tests are built (see "Where it lives").
Code: `migrate/internal/vaultdiff/laws_*_test.go`.

## What is evaluated

The only rule-set language in this repository with path patterns, specificity and an explicit
`deny` is the Vault/OpenBao ACL policy language that `keyorix-migrate` reads. Its in-repo
evaluator is `vaultdiff.Local` (`migrate/internal/vaultdiff/eval.go`). The Keyorix runtime
authorisation (RBAC grants, PAT restrictions) has no deny and no pattern precedence and is covered
by `docs/formal/smt-decisions/SPEC.md`; it is out of scope here.

Reading note: `Local` is test-harness code of the migration tool, written from the Vault
documentation. It is not what a Keyorix server runs at request time. These laws therefore check
the harness's model of Vault, which `docs/fuzzing/vault-diff.md` uses as a stand-in until a real
server is available; they do not check Vault itself.

### Function and inputs

`Capabilities(policies, paths) -> map[path] -> capability list`, a subset of
`read create update delete list sudo patch`, or `["deny"]` (also the answer when nothing matches).

| Input | Here |
|---|---|
| principal | a token holding exactly the given policy set; no identity, no entity |
| action | the capability names in the answer |
| resource | the request path |
| context | none (see "Not covered") |

### Semantics (reference for the independent evaluator)

1. Stanzas with the same path (across all policies) merge into one rule: capabilities are unioned;
   `deny` in any of them makes the rule `deny` only.
2. A rule whose pattern has no `+` segment and no trailing `*` is exact: if it equals the path it
   is the selected rule, regardless of any wildcard rule.
3. Otherwise, among the matching wildcard rules, one is selected by priority: first wildcard later,
   then pattern not ending in `*`, then fewer `+` segments, then longer, then lexicographically
   larger.
4. `+` matches exactly one non-empty segment; a trailing `*` matches any suffix (it may cross `/`);
   `*` elsewhere is literal; templated stanzas (`{{`) never match.
5. The answer is the selected rule's capabilities; none selected, or a `deny` rule: `["deny"]`.

The consequence that shapes every law below: **precedence is by specificity, not deny-wins.** A
deny on a broad pattern does not override a more specific allow, and a more specific allow can hide
a broader allow's capabilities. "Deny dominates" holds only between stanzas on the same path.

## Laws

`S` is a policy set, `q` a query, `E(S, q)` the answer. "allow stanza" means non-empty
capabilities without `deny`.

| Id | Law | Holds? |
|---|---|---|
| L1 | Permutation invariance: reordering stanzas, reordering or regrouping policies does not change any answer. | yes (semantics 1-5 mention no order) |
| L2 | Deny dominates at equal specificity: `E(S + deny(p) + allow(p)) = E(S + deny(p))`; an exact `p` queried at `p` is `deny`. | yes (rule 1) |
| L3a | Adding an allow stanza at `p` changes no answer for a `q` that `p` does not match. | yes |
| L3b | Adding an allow stanza never turns an allow answer into deny. | yes |
| L3c | Adding an allow stanza turns a deny answer into an allow only for queries where the new stanza's path is the selected rule. | yes (restricted form) |
| L3x | "Adding an allow never turns a deny into an allow", unrestricted. | **no, by design**: a more specific allow beats a broader deny. Recorded as EXPECTED-DIFFERENCE against the naive claim; L3c is the stated form. |
| L4a | Adding a deny stanza at `p` changes no answer for a `q` that `p` does not match. | yes |
| L4b | Adding a deny stanza never turns a deny answer into an allow. | yes |
| L4c | Adding a deny stanza leaves each answer unchanged or makes it `deny`. | yes |
| L5 | Removing a stanza whose pattern matches no query in the domain changes no answer on that domain. | yes |
| L6 | Duplicating a stanza (in place, or into another policy) changes nothing. | yes (union and deny are idempotent) |
| L7 | A pattern built by refining a parent (a `+` replaced by a literal, or a suffix appended after a literal head of a glob) allows, alone, only paths its parent allows alone. | yes |
| L8 | Normalisation is idempotent: the merge of the policies rebuilt from a merge equals that merge, and answers are unchanged. | yes |

Each law is written against the `Evaluator` interface, so the same checker runs on `Local`, on the
reference and on planted-defect evaluators.

## Oracles and what they do NOT verify

- **Differential `Local` vs reference** (written in the test from the Semantics section, with a
  regular-expression matcher and a comparator chain instead of `Local`'s segment walk): agrees on
  the domain. It does not verify that either matches real Vault; both are one author's reading of
  the documentation. `vaultdiff.RealServer` is the oracle for that and has not been run.
- **Laws L1-L8**: check relations between answers, so they do not need the reference, except L3c,
  which asks the reference which rule is selected. They do not verify any answer in absolute terms
  (a consistently wrong precedence order satisfies all of them).
- **Exhaustive domain**: about 67 patterns over segments `a`, `b`, `+`, partial `a*`, `*`, one
  never-matching literal and one templated form, rule sets of up to two stanzas, queries over
  segments `a`, `ab`, `b` to depth 3 (depth 4 for L7). It says nothing about longer paths, longer
  segments, or rule sets of three or more stanzas beyond the random and fuzz coverage.
- **Fuzz target**: decodes the existing 7-byte stanza records; coverage-guided, so a pass is not a proof.

## Not covered

Context conditions and time windows: Vault ACL has none in the evaluated subset
(`allowed_parameters`, `required_parameters`, response wrapping TTLs, Sentinel policies, and
identity-group policies are not modelled); templated stanzas are treated as never matching because
the principal has no entity. `list` trailing-slash handling, KV v2 `data/` versus `metadata/` text
semantics and the migration mapping (`accessplan`) are out of scope. Keyorix RBAC expiry (grants
with `ExpiresAt`) is a time window and is covered by `docs/formal/smt-decisions`, not here.

## Where it lives

- `laws_ref_test.go`: the reference evaluator and the two planted-defect variants.
- `laws_test.go`: the law checker, the exhaustive and random drivers, the red proofs.
- `laws_fuzz_test.go`: `FuzzPolicyLaws`.
- ALGLAWS-1 (laws over operation sequences) does not exist on this tree; nothing here duplicates it.
