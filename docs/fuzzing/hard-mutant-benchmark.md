# Hard-mutant benchmark

Any change meant to make fuzzing better (token seeds, a new oracle, milestone
pruning, field weighting, a longer budget) needs mutants that the **seed corpus
does not kill** but **fuzzing sometimes does**. Two earlier experiments (field
weighting, milestone pruning) came out null for a structural reason: the planted
mutant was killed by the seeds before any fuzzing, so the experiment measured
nothing about fuzzing. This page is the selection procedure for such mutants and
the protocol the A/B runs on them.

`tools/oraclehealth -classify` does the selection. Plain `oraclehealth` (no
`-classify`) is unchanged.

## Selection procedure

For each sampled mutant (`-max`, `-seed`, `-funcs` as before):

1. **Seed-only pass.** `go test -run '^<Target>$' -count=1`, no `-fuzz`: only the
   seed corpus runs. If it fails the class is **SEED-KILLED** and no fuzz trial
   is spent.
2. **T fuzz trials** (`-trials`, default 10), each `-fuzztime` long, run as
   `go test -run '^$' -fuzz '^<Target>$'`. Every trial gets an **empty fuzz cache**
   (`-test.fuzzcachedir` on a fresh directory), and crashers written to
   `testdata/fuzz/<Target>` are removed after each trial, so trials do not learn
   from each other. A trial is a kill when the target itself fails.
3. **Class** from k kills in T trials (fraction f = k/T):

| class | meaning |
|-------|---------|
| SEED-KILLED | the seed replay fails; no trials |
| HARD | `-hard-lo` <= f <= `-hard-hi` (defaults 0.2 and 0.8, both inclusive) |
| EASY-FUZZ | f > `-hard-hi` |
| RARE-FUZZ | 0 < f < `-hard-lo`: killed sometimes, too rarely to benchmark at this T (not in the original brief; a mutant killed 1 time in 10 has to land somewhere, and it is never emitted as HARD) |
| NEVER | k = 0 (EQUIVALENT-SUSPECTED instead, with `-equiv`, as before) |
| TIMEOUT, BUILD-FAIL, ERROR | as in plain mode; ERROR makes the tool exit non-zero; any trial that timed out with k = 0 gives TIMEOUT, never NEVER |

Output: `-out report.json` has per mutant `id`, `location` (file:line), `operator`,
`class`, `k`, `T`, `seed_killed` and `trials` (verdict and wall seconds of each
trial; for a killed trial that is the time to first kill plus test-binary
startup). `-summary` prints a count-by-class table. `-emit-hard hard.json`
writes only the HARD mutants: id, target, file, line, function, operator, the
replaced and replacement fragment, the SHA-256 of the mutated file, and the
selection-time k and T.

## Pre-registered A/B protocol

Both arms run on the **same frozen list**: `-classify -hard-list hard.json`. That
mode runs exactly the listed mutants (sampling flags are ignored), runs the seed
pass but still gives every mutant all T trials (so a seed change in an arm cannot
shortcut the comparison), and **refuses to run** if the SHA-256 of the mutated
file, of the package's non-test sources, the package path, or the mutant ids no
longer match the list. Test files and seeds are free to differ between arms (that
is what an arm changes); their hash is recorded in the report as `harness_hash`.

Fixed before the first run, in the experiment's own write-up, and not changed
afterwards:

- **N = 10** trials per mutant per arm (`-trials 10`), same `-fuzztime`, same
  machine class, same `-parallel`/`-gomaxprocs`, arms interleaved or run back to
  back on one rig, never on different rigs.
- **Metric:** per mutant kill fraction k/N; arm score = mean over the frozen
  list. Compare per mutant (paired), not pooled.
- **Effect threshold, in percentage points of that mean, written down before
  measuring** (for example "arm B wins if its mean kill fraction is at least
  15 points above arm A, and at least as many mutants improve as worsen").
  The threshold is chosen per experiment from what would change a decision; it
  is not defaulted here.
- **Reported in full even when null:** the table of per-mutant k per arm, the
  mean difference, the number of mutants better/worse/equal, and which side of
  the threshold it fell on. A null result is published as a null result.

## Honest limits

- Fuzz trials are noisy. With T = 10 a true kill probability of 0.5 shows k
  anywhere from about 2 to 8; a mutant can land in HARD by chance, and one near a
  class edge can move class on a re-run. The selection k and T are stored in the
  list so regression to the mean can be checked: on re-measurement, HARD
  mutants as a group drift toward the middle.
- HARD depends on the budget and the machine. A mutant that is HARD at 15 s may
  be EASY-FUZZ at 60 s and NEVER at 5 s; a faster rig kills more. A list is valid
  for the `-fuzztime` and machine class it was selected on; both are recorded in
  it.
- The source hash covers the package under test (non-test files), not its
  dependencies or the toolchain; a dependency change can alter a class without
  tripping the guard. Selection is only as large as `-max`: the list is a sample
  of mutants, not of defects.
- The seed-only pass classifies by the seeds of the harness at selection time.
  An experiment that adds seeds may turn a HARD mutant into a seed kill; that is
  a real effect of the arm and shows as `seed_killed` in its report.
- Classes are per (mutant, target). Equivalent mutants cannot be told apart from
  hard ones by k = 0 alone; `-equiv` is a heuristic, not a proof.
