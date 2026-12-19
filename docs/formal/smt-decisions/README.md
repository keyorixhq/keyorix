# SMT decision witnesses (SMT-DECISION-1)

An SMT-LIB encoding (z3, Python standard library only) of three authorisation decision
functions, written from the independent specification [`SPEC.md`](SPEC.md) and not from
the function bodies:

- A: `PATRestriction.Allows` with the scope hierarchy, and `DecodePATScopes`;
- B: `IPInCIDRs` with `ParseAllowlistCIDR` and `NormalizeIPv4MappedCIDR` (128-bit
  addresses, IPv4-mapped forms, prefix lengths 0..128, malformed entries);
- C: `AuthorizePrincipal` on a small world: direct and group grants at global, project and
  environment scope, project-scoped memberships, expiry, the override flag, machines, and an
  optional PAT restriction.

It is used three ways.

1. **Witnesses.** For every decision boundary of the SPEC (first and last address of a
   prefix and the next one outside, wildcard against exact entry, one scope level above
   and below, empty and duplicate entries), the solver picks a request on each side and
   the SPEC verdict for it. They are committed as [`witnesses.json`](witnesses.json) with
   the solver version.
2. **Default-build replay.** Plain Go tests replay the witnesses against the real
   functions, without z3: `internal/core/rules/smt_witness_replay_test.go` and
   `internal/core/smt_witness_replay_test.go`. A witness on an open SPEC question
   (`expect: null`) is logged with the Go verdict, not judged.
3. **Universal properties** on the encoding, each checked as UNSAT of its negation:
   P-a a restriction only narrows, P-b deny by default, P-c a wider grant never loses
   access, P-d an allow-list entry admits only addresses inside its prefix.

A seeded-random differential compares the Go functions with Go references written from
the SPEC, without z3 (`TestSMTDecisionDifferential_*` in the same two packages).

## Commands

| Command | What |
|---|---|
| `python3 docs/formal/smt-decisions/smtdec.py all` | properties P-a..P-d and the examples the sources state |
| `python3 docs/formal/smt-decisions/mutation_check.py` | plants bugs in the encoding; each must make a check fail |
| `scripts/fuzz/smt-witnesses.sh` | all checks, then rewrite `witnesses.json` |
| `scripts/fuzz/smt-witnesses.sh --check` | all checks; fail if `witnesses.json` is stale |
| `go test ./internal/core/rules/ ./internal/core/ -run TestSMT` | replay and differential (no z3) |

## Mutation check

Each mutant replaces one encoding function in memory; the baseline must be clean and
every mutant must make a property or a source example fail:

| Mutant | Caught by |
|---|---|
| a restriction that lists a permission grants it without a role | P-a |
| no covering role allows | P-b, examples |
| a grant's environment 0 read as an exact environment | P-c |
| CIDR mask one bit short | P-d |
| an IPv6 entry admits the IPv4 family | P-d |
| stored `::ffff:a.b.c.d/32` read as `::/32` | example (commit ee070d561) |
| an environment token passes at environment 0 | example (ADR-042 addendum) |
| a machine gets the override | example |
| a project membership counts in every project | P-b, example |

## What it does not cover

- Open SPEC questions (Q1..Q7) are not encoded; their witnesses are replayed and logged.
- Role permission wildcards (Q6) and grants on deleted projects, environments or groups
  (Q7): the worlds use exact permission names and live rows only.
- The properties are proved for bounded symbolic worlds (two direct grants, two group
  grants, two memberships, three roles with two permissions each); the witnesses are
  computed on one concrete world.
- The callers: the middleware that reads the source address and the restriction from a
  request, and the storage SQL as a separate unit (it is exercised through the in-memory
  core, SQLite only).
