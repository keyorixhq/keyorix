# ADR temporal claims: event order taken from the ADRs

The auth state-machine learner (`docs/fuzzing/auth-fsm-learn.md`) finds an event
order nobody wrote down by exploring the alphabet. This harness asks a narrower
question: when an ADR sentence says what must happen after a sequence of events
("a revoked PAT is denied on the very next request", "suspension ends existing
sessions"), does the server do that? Each such sentence becomes one table row.
The replay test, a mutating fuzz target and a cross-check against the learner's
intended model all read the same table.

## Files

| File | What it holds |
|---|---|
| `adr-temporal-claims.tsv` | One row per ADR sentence about the order of auth events |
| `adr-temporal-questions.tsv` | Sentences that say never/always/immediately with no event to anchor a row on, as questions for the ADR owners |
| `adr-temporal-exceptions.d/` | A mutant result that differs from the row's expectation, with the ADR sentence that explains why (`claim mutation adr section quote reason`) |
| `adr-temporal-swap-allow.d/` | Calls the identity-swap oracle must not flag, each citing the ADR sentence that permits it (`symbol principal adr section quote`; principal `bob`, `carol` or `any`) |
| `adr-temporal-crosscheck.tsv` | The pinned verdict of each claim against the learner's intended model |
| `adr-temporal-known-open.d/` | Optional: oracle verdicts registered as known-open (`id oracle note`) |
| | The three `.d/` directories hold one entry per file, named after its first two columns joined by a dot (`AT-034-04.insert-clock.tsv`), with no header row. Each entry narrows an oracle, so add one only with the ADR sentence that justifies it. The quote must pass the same check as in the claims table. |
| `server/http/adr_temporal_replay_test.go` | `TestADRTemporal_TableWellFormed`, `TestADRTemporal_Claims` |
| `server/http/adr_temporal_fuzz_test.go` | `FuzzADRTemporalSequence`, `TestADRTemporal_MutantsDeterministic` |
| `server/http/adr_temporal_crosscheck_test.go` | `TestADRTemporal_CrosscheckIntendedModel` |

## A claim row

Columns: `id adr section quote sequence expected existing_test status`.

- `quote` is copied verbatim from the ADR, 25 words or fewer, and must appear
  under the heading named in `section`. `TestADRTemporal_TableWellFormed` checks
  that against the numbered ADR file in `docs/`, so a reworded ADR fails the row instead of
  silently keeping a claim the ADR no longer makes.
- `sequence` is replay symbols separated by spaces. It uses the learner's
  alphabet (`login-ok`, `mfa-ok`, `pat-create`, `pat-revoke`, `use-pat`,
  `forced-reset`, `change-password`, `impersonate`, ...), the replay additions
  (`cache-expire`, `list-tokens`, `suspend`), and the ones this harness adds:
  `clock-4m`, `clock-6m`, `clock-25h`, `other-login`, `use-other`,
  `use-old-session` and `suspend-bob`. When the sentence needs an event the
  driver cannot produce, the cell reads `NOT EXPRESSIBLE: <missing event>` and
  the row is kept as the record of that gap.
- `expected` is about the last step: `allow`, `deny`, `code=NNN`,
  `probe=<label>` (who the session is afterwards) and `as=<label>` (who the
  call ran as).
- `existing_test` names a test that already pins the property, or `none`. The
  well-formed test fails on a name that does not exist under `server/` or
  `internal/`.
- `status` is `enforced`, `known-open`, `adr-stale`, `test-wrong` or
  `not-expressible`.

Adding a row needs no Go code: append it, run `TestADRTemporal_Claims`, and
classify the result.

## Classifying a failing row

A row that fails is one of three things, and its status says which:

- **code defect**: the ADR is current and the server disagrees. The row becomes
  `known-open`. It must keep failing; once it holds, the test asks for it to be
  set to `enforced`.
- **ADR out of date**: a later decision changed the behaviour and the ADR text
  was not updated. The row becomes `adr-stale`, which behaves like `known-open`.
- **test wrong**: the row reads more into the sentence than it says, or the
  driver cannot set up what the sentence assumes. The row becomes `test-wrong`,
  with the reason in the PR that sets it.

`enforced` rows must hold. The other statuses must still fail, so nothing sits
in the table as a permanent skip.

## Oracles on the last step

After a row's own expectation holds, two more checks run on its last step:

- **Identity swap.** A last step that succeeded is repeated as `bob`, a user
  with only the default grants, and as `carol`, project admin of a project the
  subject has nothing to do with. Both must be denied unless
  `adr-temporal-swap-allow.d/` has an entry for that call, citing the ADR sentence
  that permits it (for example a self-service route every user may call).
- **Existence leakage.** On a route where an ADR states an anti-enumeration
  rule, an object the caller may not see must get the same answer as one that
  does not exist. Routes the ADRs say nothing about go to the questions file
  (`AQ-EXIST-01`), not into the oracle.

## Mutations

`FuzzADRTemporalSequence` starts from an enforced row's sequence and applies
one mutation: `reorder` (swap two events before the last), `insert-cache-expire`,
`insert-clock` (a 6-minute step), `duplicate`, or `concurrent` (the events
between the midpoint and the last step run at once on forked clients). A mutant
counts only if every step that succeeded in the original still succeeds, so
the setup the claim talks about was rebuilt; otherwise the input is skipped as
vacuous. The row's expectation must then hold, or
`adr-temporal-exceptions.d/` must list the (claim, mutation) pair with the ADR
sentence that explains the difference (for example a clock step that moves a
challenge past its 5-minute bound). `TestADRTemporal_MutantsDeterministic`
runs every mutation kind at four fixed positions over every enforced row, so
the mutations run in CI without the fuzzer (skipped under `-short`).

Run a campaign locally for no more than 60 seconds:

    GOFLAGS= go test ./server/http -run '^$' -fuzz '^FuzzADRTemporalSequence$' -fuzztime 60s

## Cross-check against the intended model

`TestADRTemporal_CrosscheckIntendedModel` runs every claim whose sequence uses
only the learner's alphabet through `intendedAuthFSM` and compares the model's
prediction on the last step with the claim. The verdicts are pinned in
`adr-temporal-crosscheck.tsv`: `agree`, `contradict` or `not-covered` (with the
reason: no clock in the model, one device only, a symbol outside the learner's
alphabet). A new contradiction, or a pinned verdict that no longer comes out,
fails the test. The test also logs the intended transitions that no claim
passes through: parts of the model that no ADR sentence in the table backs.

## How the table was checked

The table was checked against defects fixed in the past, and against planted
changes. Method: export the fix's parent commit to a scratch directory, copy the
three test files and the tables into it, run, then compare with the fix commit.
Drivers that the parent lacks were adapted in the scratch copy only, and the PR
lists those adaptations. Planted changes were applied with `go test -overlay`,
which leaves every production file in the tree unchanged.

- A historical fix (265b7e0b9, the session kept after a password change was
  answered 401 for the cache TTL) is caught: two rows fail at its parent and
  hold at the fix.
- Most other auth fixes of the same period are not caught. Each needs something
  the driver does not have: a fault in the revoke sweep or in the audit write, a
  second replica, a clock step between 12 h and 24 h, or an event order no row
  states.
- Planted changes: dropping every cache eviction and re-check of a revoked PAT,
  dropping every path that ends a suspended account's sessions, and inverting
  the MFA challenge expiry comparison are each caught. Returning a secret value
  before its audit row is written is not caught, because the row that states it
  is `NOT EXPRESSIBLE`.
- Removing only one layer of a layered check (for example only the cache
  eviction on PAT revoke) changes nothing observable, because the remaining
  layers still deny. The table cannot tell such a removal apart from no change.

## What this cannot do

- **ADR text is a hypothesis, not an oracle.** A row says what an ADR sentence
  claims. When the server disagrees, either side can be wrong, and the
  classification above is a human judgement recorded in `status`.
- **Claims go stale.** A row is only as current as the ADR it quotes. The quote
  check catches a reworded sentence, but not a decision recorded in a later ADR
  that never touched the earlier text.
- **It cannot find what the ADRs do not say.** A defect in an event order no ADR
  sentence talks about is outside the table by construction. The learner and
  the differential fuzzers cover that space. The questions file records the
  places where an ADR states a property without an event to anchor a row on.
- **The driver limits the table.** No fault injection, one replica, one process
  clock and a fixed set of clock steps. The rows marked `NOT EXPRESSIBLE` name
  each missing event.
