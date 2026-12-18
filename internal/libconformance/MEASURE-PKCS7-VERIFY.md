# Measuring the PKCS7.Verify harness (PKCS7-VERIFY-HARNESS-2)

How to measure, on the measurement server, whether the strengthened
`FuzzPKCS7Verify` kills more library mutants than the previous harness. Nothing
here runs on a developer machine: the Mac is compile-only for harness code.

## Baseline (before this change)

Measured 2026-12-18 with `crbx-fz health --callees --callee-depth 3` against
digitorus/pkcs7 at the pin `a476de3098e4`:

| Target | Depth | Mutants | Killed | Survived | Notes |
|---|---|---|---|---|---|
| `FuzzPKCS7Verify` | 1 | 0 | n/a | n/a | no mutants at depth 1 |
| `FuzzPKCS7Verify` | 3 (first 20) | 20 | 8 | 12 | 10 not reached, 2 reached but unobserved |

Note: `go.mod` pins `7cfcfa4eef35`, the measured pin is `a476de3098e4`. The
two copies have an identical `verify.go`; `sign.go` and `pkcs7.go` were not
diffed, so run the measurement against the pin you intend to report on and say
which.

## Commands

The server script `/opt/md/scripts/measurement-day/28-health-libconf2.sh` was
not visible from the sandbox this change was written in; the commands below
follow the layout described in the task (harness copied to
`aiharness3/pkcs7/lc`), not a copy of the script. Check them against the script
before running.

```sh
# 1. Copy the harness files (all of them: the verify harness uses helpers from
#    the scenario and oracle files, and the corpus directory).
cd /path/to/keyorix
mkdir -p aiharness3/pkcs7/lc
cp internal/libconformance/verify_pkcs7_fuzz_test.go \
   internal/libconformance/verify_pkcs7_scenarios_test.go \
   internal/libconformance/verify_pkcs7_oracle_test.go \
   aiharness3/pkcs7/lc/
cp -r internal/libconformance/testdata aiharness3/pkcs7/lc/testdata

# 2. Health run at depth 3 over the whole mutant set (--max 80).
crbx-fz health --target pkcs7.PKCS7.Verify --fuzz-func FuzzPKCS7Verify \
    --callees --callee-depth 3 --max 80
```

Record the full output, the harness commit SHA, the library pin and the
fuzz time budget next to the result. Also run, for comparison, the same
command with the harness from `origin/main` (the baseline) in the same
session, so both numbers come from the same machine and mutant list.

`lc_degenerate` (`degenerate_cert_pkcs7_fuzz_test.go`) is self-contained now;
copy that single file and run its health target the way the existing script
does. It should build and pass on unchanged library code.

## Pre-registered success criteria

Fixed before the measurement. Reached fraction = mutants whose line the
harness executes; killed fraction = mutants the harness detects. Both over the
first 80 mutants at depth 3 of `pkcs7.PKCS7.Verify`.

| Criterion | Baseline | Proposed threshold | Status |
|---|---|---|---|
| Reached fraction at depth 3 | 10 of 20 not reached, so 10/20 = 50% | at least 85% | `DECIDED BY ANDREI` |
| Killed fraction at depth 3 | 8/20 = 40% | at least 65% | `DECIDED BY ANDREI` |
| Killed fraction among reached mutants | 8/10 = 80% | at least 80% (must not drop) | `DECIDED BY ANDREI` |
| Seed corpus replays green under `go test` | n/a | 100% of 63 seeds plus the f.Add seeds | `DECIDED BY ANDREI` |
| Harness runs on the server without a failure on unchanged library code | n/a | no failure in the whole budget | `DECIDED BY ANDREI` |

How the numbers are read:

- The thresholds are proposals. If the measurement misses one, the result is
  reported as a miss with the surviving mutants listed, not re-fitted.
- A survivor that is an equivalent mutant (no observable behaviour change) is
  listed and counted as a survivor unless the report names why it is
  equivalent; do not remove it from the denominator silently.
- "Reached but unobserved" survivors count as the oracle's fault, "not
  reached" survivors as the seeds' fault. Report both counts.

## What a miss would mean

- Many "not reached" survivors left: a branch has no seed. Find the input
  property in the scenario table that is missing.
- Many "reached but unobserved" survivors left: the oracle does not see that
  fact. The oracle checks entry-point agreement, trust monotonicity, the
  independent re-derivation of every acceptance, and the verdict of exact seed
  bytes; it does not check the content-type attribute (the library does not
  either) or ML-DSA signatures.
