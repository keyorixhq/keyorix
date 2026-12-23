# Seed enrichment from the specification (SEEDS-ENRICH-1)

A coverage-guided fuzzer starts from the seeds in `testdata/fuzz/<Target>/`
and from the `f.Add` calls. Most of ours were written from the code. This adds
seeds derived from three specifications that already exist in the tree, so the
first minutes of a campaign start from inputs that reach each decision branch,
each ADR event order and each state transition.

`scripts/fuzzing/seeds` generates them. It reads only the specification files
below, never a stored crash or corpus file, and writes `go test fuzz v1` files.

## Sources and the targets that consume them

| Source | Spec file | Target | Package | `f.Add` types | What a seed is |
|---|---|---|---|---|---|
| (a) SMT witnesses (SMT-DECISION-1) | `docs/formal/smt-decisions/witnesses.json` | `FuzzPATRestrictionAllows` | `internal/core/rules` | `[]byte` | one `pat` witness: restriction and query as the byte program below |
| (a) | same, `decode` list | `FuzzDecodePATScopes` | `internal/core/rules` | `string` | the witness's stored column, verbatim |
| (a) | same, `decode`, `cidr` and `normalize` lists | `FuzzDecodePATCIDRs` | `internal/core/rules` | `string` | a stored column: a decode witness, or the JSON array of one allow-list or stored entry |
| (b) ADR temporal claims (ADR-TEMPORAL-1) | `docs/fuzzing/adr-temporal-claims.tsv` | `FuzzADRTemporalSequence` | `server/http` | `uint8, uint8, uint8, uint8` | (row, kind, i, j): an enforced claim and one mutation of its event sequence |
| (c) transition cover (mealy, auth-FSM learner) | `accessModel()` in the generator | `FuzzKeyorixHTTPAPISequence` | `server/http` | `[]byte` | a cover word as grant/revoke/read steps |
| (c) | same | `FuzzConcurrentOpsLinearizable` | `server/http` | `[]byte` | a cover word as the ops of two goroutines |

The `cidr` and `rbac` witnesses decide `IPInCIDRs` and `AuthorizePrincipal`
with an address or a principal as input. No fuzz target takes those inputs
directly (the `rbac` worlds need rows, not bytes), so they stay with the replay
tests in `internal/core`; only the stored-column side reaches a fuzz target.

## Encodings

A corpus file is `go test fuzz v1`, then one line per `f.Add` argument:
`[]byte("\x01\x05")`, `string("[\"10.0.0.0/8\"]")`, `uint8(3)`.

- **`FuzzPATRestrictionAllows`** (`checkPATAllowsAlgebra`): count (`% 9`), then
  per permission a selector byte and either the vocabulary index (selector
  `% 4 != 0`, index into `patFuzzVocab`) or a raw token (selector `% 4 == 0`,
  a length byte `% 7`, then the bytes); then restriction project and
  environment (`% 4`); the query permission the same way; the query project
  and environment (`% 4`). A witness with a token over six bytes, or a project
  or environment above 3, does not fit and is skipped, because `% 4` would
  alias it to another value.
- **`FuzzDecodePATScopes` / `FuzzDecodePATCIDRs`**: the raw column string.
- **`FuzzADRTemporalSequence`**: `row` indexes the claims with status
  `enforced`, in table order (`% len`); `kind` is 0 reorder, 1 insert
  cache-expire, 2 insert clock, 3 duplicate, 4 concurrent; `i`, `j` are the
  positions. The generator emits one seed per enforced row and per kind the
  mutation applies to, with `i` just before the last step, so the mutated
  event lands next to the step the claim measures.
- **`FuzzKeyorixHTTPAPISequence`**: first byte `0xFF` (every operation), then
  three bytes per step: op (`% 3`: grant, revoke, read), principal or reader,
  project. A read uses reader byte 3, which selects principal 0's own token.
  Each cover word is emitted twice: with plain op bytes and with 3 added to each
  (same operation, the other value of the first-byte probe gate `body[0] % 4`).
- **`FuzzConcurrentOpsLinearizable`**: two header bytes (`0 0`: two goroutines,
  GOMAXPROCS 2), then four bytes per op: kind (`% 7`: 0 grant, 1 revoke, 2
  read), principal, secret, yield. Consecutive ops go to alternating
  goroutines.

The transition cover comes from a Mealy machine of principal 0's access to two
projects (none, granted, revoked after a grant; a read answers allow only
while granted): nine states, six inputs. For each state the generator takes the
shortest access word (breadth first from the initial state, as
`internal/fuzzutil/mealy` does for a learned machine) and appends each input,
which gives 54 words of at most five steps. The same cover can be taken from a
machine the auth-FSM learner produced (`docs/fuzzing/auth-fsm-learn.md`), but
the auth-FSM test does not run as a fuzz target, so its alphabet has no
byte-program consumer yet.

## Properties of the generator

- Deterministic: the same specification files give the same bytes; a file is
  named `spec-<source>-<12 hex of its sha256>`.
- Each file is under 4 KiB, holds only fixed vocabulary strings, addresses and
  small integers, and reads no secret and no stored finding.
- By default it writes under `.scratch/fuzz-seeds/`, mirroring
  `<package>/testdata/fuzz/<Target>/`. It writes into `testdata` only with
  `-into-testdata -only <Target,...>`; the flag without `-only` is refused,
  because seeds are committed per target, where they helped.

## Reproduce

Generate (all targets) outside `testdata`:

    go run ./scripts/fuzzing/seeds

Try one target with and without them (build once, then run each side; a fresh
fuzz cache directory per run keeps one run from feeding the next):

    go test -c -fuzz '^FuzzPATRestrictionAllows$' -o "$TMPDIR/rules.test" ./internal/core/rules
    cd internal/core/rules
    GOMAXPROCS=2 nice "$TMPDIR/rules.test" -test.run '^$' -test.fuzz '^FuzzPATRestrictionAllows$' \
      -test.fuzztime 120s -test.parallel 2 -test.fuzzcachedir "$TMPDIR/cache-base"
    cp -r ../../../.scratch/fuzz-seeds/internal/core/rules/testdata/fuzz/FuzzPATRestrictionAllows/. \
      testdata/fuzz/FuzzPATRestrictionAllows/
    GOMAXPROCS=2 nice "$TMPDIR/rules.test" -test.run '^$' -test.fuzz '^FuzzPATRestrictionAllows$' \
      -test.fuzztime 120s -test.parallel 2 -test.fuzzcachedir "$TMPDIR/cache-seeded"

Compare the last `new interesting: N (total: M)` line and the time of the first
`new interesting` after the baseline phase. Remove the copied files again
unless the seeds are to be committed. Tests of the generator:

    go test ./scripts/fuzzing/seeds
