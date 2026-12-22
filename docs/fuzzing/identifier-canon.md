# Identifier canonicalisation (KCANON-1)

Two names that normalise equal must get the same uniqueness treatment, the same
lookup result and the same authorisation decision. Where they do not, a name can
be created twice, shadowed, or reach an object a policy meant to protect.

This page records how each identifier is normalised at create, at lookup and at
policy match, as read from the code on the commit that added it, and what checks
the rules. Rules not read are marked "not examined".

## The two profiles

`internal/identity` is the single normalisation boundary (see its `INVARIANTS.md`):

- **FoldedName** (`NewFoldedName`): PRECIS Freeform + lower-case mapping + NFC.
  Rejects control and bidi characters and an empty result. Keeps the supplied
  spelling for display, stores the folded form. Used where a human reads the name
  to decide who has what.
- **AddressName** (`NewAddressName`): PRECIS OpaqueString (NFC, other-space mapped to
  a plain space, control and bidi refused). Does **not** fold case. Used where the
  name is an address.

Neither profile applies NFKC: fullwidth letters, ligatures and similar are distinct
names. Neither trims, collapses separators, removes dot segments or
percent-decodes; those are separate rules, below.

## Per identifier

| Identifier | At create | At lookup | At policy match |
| --- | --- | --- | --- |
| Username | Core charset check (ASCII letters, digits, space, `. _ @ + -`), length 3 to 50, no leading, trailing or repeated whitespace; then FoldedName. Unique on the folded column. | FoldedName of the lookup key; a key that fails to normalise is "not found". The charset rule is **not** applied (accounts stored before it keep working). | Grants are by user id. No name-keyed policy. |
| Email | Format regex (ASCII local part and domain); FoldedName. Unique on the folded column. | FoldedName of the key, same fallback. | `HasPermissionByEmail` resolves the email by the lookup above, then checks by user id. |
| Project name | `validateIdentifier` (ASCII letters, digits, space, `- _`, whitespace rule), length cap, FoldedName. Unique on the folded column among live projects. | `GetProjectByName` is documented as case-insensitive. | Grants are by project id. |
| Environment name | Same identifier rule and length cap as a project. Uniqueness per project. | By id in the paths read. | By id. |
| Role name | `validateIdentifier`, length bounds, FoldedName, refused when it folds onto a built-in role name. Names are immutable. | **Two lookups, on purpose (#5909).** `storage.GetRoleByName` is the raw `name` column, exact match; core's name-addressed paths (invite, membership, `AssignUserRoleScoped`, SSO role mapping, break-glass, the admin check) use it, so `Admin` never becomes `admin`. `storage.GetRoleByNameFolded` (exact first, then `name_folded`) is read-only and serves `GET /api/v1/roles/by-name` only; the answer shows the stored spelling. | Role grants are by role id. The admin check uses fixed built-in names, exact. |
| Group name | Length cap only in core, then FoldedName. Unique on the folded column. | Not examined. | By group id. |
| Secret name | Optional name policy (length, pattern), then AddressName. Case is kept, so `A` and `a` are two secrets. Slashes, dot segments, a trailing slash, percent signs and edge whitespace are **literal characters**: nothing is trimmed, collapsed or decoded. Unique per project and environment, by an existence pre-check. | AddressName of the key, exact match per project and environment. | Grants (role, ACL, share, ownership) are by secret id; an ACL may apply to an ancestor folder by parent id, not by name prefix. |
| Secret reference `project/environment/name` | `ParseSecretRef` trims each of the three parts and splits on the first two slashes. | Project part by the project lookup; name part as the secret lookup. | By the resolved ids. |
| Secret tags | Raw text must be valid UTF-8, trimmed, no control characters left inside, lower-cased (`strings.ToLower`, not NFC), max length, de-duplicated. | The tag filter trims and lower-cases the same way, with no NFC. | Not a policy input. |
| PAT, API key and machine token names | Not examined beyond "name required" for a personal token. | Not examined. | By token id. |
| Path-pattern policies | None found: no glob or prefix policy engine exists over secret names; authorisation is by id. | n/a | n/a |

## Consequences the oracle depends on

- Uniqueness and lookup must use the same function. For users and projects both go
  through the same fold. For secrets both go through AddressName. For roles
  uniqueness folds and the lookup does not (see the report of the survey).
- Because authorisation is by id, a spelling variant can only change a decision by
  changing **which id a name resolves to**. The oracle therefore checks resolution
  (lookup and uniqueness agreeing) and, where an operation is addressed by name,
  that a principal with no grant is still refused.

## What checks it

| Piece | Where |
| --- | --- |
| Variant generator | `internal/fuzzutil/identcanon` (`Variants`) |
| Oracle (pure decision plus a live `Check`) | `internal/fuzzutil/identcanon` (`Violations`, `Check`) |
| Planted-defect proofs of each rule | `internal/fuzzutil/identcanon/oracle_test.go` |
| Core adapters (user, email, project, role, secret) | `internal/core/identcanon_adapters_test.go` |
| Survey over the real core, with the documented gap pinned | `TestIdentCanonOracle_RealCore` |
| Red proof on the real core (planted case-insensitive lookup) | `TestIdentCanonOracle_RealCore_PlantedFoldLookupIsReported` |
| Fuzz target (kind, variant class and a raw variant from the input bytes) | `FuzzIdentCanon` (`internal/core`) |

## Reports and what the oracle does not verify

- `SPLIT-IDENTITY`: uniqueness and lookup disagree about whether Y is X, in either
  direction.
- `POLICY-SHADOW`: an operation addressed by Y acted on X and was allowed for a
  principal that holds no grant anywhere.
- `CROSSED-OBJECT`: X and Y both exist, and a later lookup of one answers with the
  other.

It does **not** verify: that a rejected variant was rejected for a good reason or
consistently across transports (HTTP, gRPC, CLI decoders sit in front of core and
are not run); any decision for a principal that does hold grants (an over-grant to
a granted principal is invisible); path-pattern policies (none exist); groups, tags,
labels, API-key and token names, environment names; SCIM and SSO sourced names,
which reach the same constructors by other entry points; Postgres collation (the
run is SQLite); concurrent creates of two spellings (a race, not a canonicalisation
question); or output encoding (a separate topic).
