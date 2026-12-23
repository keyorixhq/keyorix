# Arithmetic-conversion oracle: G115 triage

ORACLE-RACE-ARITH-1, item 3. Report-only: nothing here changes production code.

A fuzz harness checks a function's result against an oracle. Today none of our
oracles looks at integer narrowing (`int` to `uint16`, `uint64` to `int64`, and so
on): a conversion that silently wraps produces a wrong size, offset or length, and
nothing downstream notices unless a test happens to hit the boundary. gosec rule
G115 ("integer overflow conversion") finds those conversions statically. This
document triages what it finds and says which ones a harness could check.

## How the list was made

```
gosec -include=G115 -nosec -exclude-generated -fmt=json ./...
```

- gosec was installed locally (`~/go/bin/gosec`), so the fallback (`go vet` plus a
  go/analysis pass) was not needed. `go vet` has no conversion check of its own.
- `-nosec` makes gosec ignore the `#nosec G115` annotations. Without it the run
  reports 4 hits (all in `fuzzkit/stdkit`), because the tree carries 71
  `#nosec G115` annotations in non-test Go files, and an annotation hides a hit from
  the default run. The triage uses the unsuppressed run.
- Scope: non-test code of the root module plus the directories gosec walks under it
  (`cli/`, `fuzzkit/`, `migrate/`, `scripts/`, `tools/`). 1790 files, 376k lines.
  Generated files are excluded.
- 44 findings, 35 distinct (file, line, conversion) rows. The counts below use the
  35 rows. A row with two conversions on one line counts once per conversion type.

## Categories

The brief's three categories, plus two that the data needed:

| Category | Meaning | Rows |
|---|---|---|
| (a) | Fed by input that a fuzz harness reaches (archive content, key files, wire lengths) | 4 |
| (b) | Guarded already: a range check or validation sits in front of the conversion | 2 |
| (c) | Constants only, or bounded by construction (hash bit reinterpretation, fixed slot sizes, runtime counters) | 5 |
| (d) | Test-support or tooling code that no production path calls (fuzz kits, fixtures, release scripts) | 23 |
| (e) | Fed by the operating system (`statfs`), not by input a harness can drive | 1 |
| | Total | 35 |

How a row was assigned: read the conversion and the 10 lines around it, then
followed the value back to its source with `rg`. "Reached by a harness" means a
`Fuzz*` function in the inventory (`oracle-race-inventory.md`) calls the function
that holds the conversion, directly or through the code it drives.

## Production rows (12)

| File:line | Conversion | Source of the value | Category | Existing harness reaching it |
|---|---|---|---|---|
| `internal/pqwrap/pqwrap.go:349` | int to uint16 | length of the sealed key in an envelope | (a), guarded by `sealedLenOK` in `Marshal` | `FuzzParseEnvelope` checks parse then marshal; **`FuzzEnvelopeLengthFieldArithmetic`** (this PR) checks the narrowing |
| `internal/pqwrap/keyset.go:380` | int to byte | number of hybrid recipients in a key-set header | (a), callers bound it by `MaxRecipients` (16) | `FuzzOpenKeyFile` (reads, does not write) |
| `server/admin/restore.go:1023`, `:1024` | uint to int64 | `ID` field of each staged `audit_events` row, decoded from archive JSON | (a) | `FuzzBackupRestoreRoundTrip`, `FuzzXverRestore` (neither names a value near the signed limit in its seeds) |
| `internal/storage/postgres_open.go:118` | int to int32 | native read pool size from configuration | (b), validated to `MaxNativeReadPoolMax` | none |
| `internal/auditverify/sqlite_wal_copy.go:160` | uint64 to int64 | free block count times block size from `statfs` | (b), bounded above, annotated | none |
| `internal/pqwrap/keyset.go:385` | int to uint16 | length of a slot body | (c), slot bodies are fixed-size, under 4 KiB | `FuzzOpenKeyFile` |
| `internal/storage/store/local_named_lock_tx.go:31`, `:32` | int64 to uint64, uint64 to int32 | 64-bit FNV hash of the lock key, split into two 32-bit halves | (c), bit reinterpretation by design | none |
| `internal/storage/store/local_named_lock.go:168` | uint64 to int64 | the same hash | (c) | none |
| `server/grpc/services/system_service.go:121` | int to uint32 | `runtime.NumGoroutine()` | (c) | none |
| `internal/backupfmt/preflight.go:34` | uint64 to int64 | free blocks times block size from `statfs` | (e) | `FuzzCheckFreeSpaceMonotonic` already checks the arithmetic around it |

## Category (d), 23 rows, not production

`fuzzkit/stdkit/dict`, `fuzzkit/stdkit/dictgen` (4), `internal/fuzzutil/hostile`
and its `migrate/` twin (7), `internal/fuzzutil/egressref` (1),
`internal/dynamic/dynamictest` (1), `internal/testutil/schedfuzz` (1),
`cli/internal/sigverify/sigtest` (4), `tools/oraclehealth` (2),
`scripts/e2e/livereplay` (1), `scripts/release/readbackkeys` (2). These build
fixtures, wire bytes for hostile peers, or seeds. A wrapped value there yields a
wrong fixture, not a wrong production result, so no harness is proposed.

## Top harness proposals

Only four rows are category (a); the fifth proposal is the best of the remaining
production rows by reach. Each says which field carries the length or size, and
which reference the oracle compares against.

| # | Function | Field | Oracle (reference) | Status |
|---|---|---|---|---|
| 1 | `pqwrap` `(*Envelope).Marshal` / `encode` | `len(Sealed)` into a 2-byte length field | `math/big` length read back from the wire must equal the sealed length; accepted range must equal 1..`MaxKeySize` key bytes plus 28 bytes overhead; sizes equal `EnvelopeSize` | **implemented**, `internal/pqwrap/length_field_oracle_fuzz_test.go` |
| 2 | `server/admin` `archiveHeadFromStagedAuditEvents` | `ID` of each staged audit row, a `uint` from archive JSON | `math/big` maximum over the decoded IDs; the function must return exactly that maximum, or an error when the maximum does not fit in `int64` | proposed; needs boundary seeds at 2^63-1, 2^63 and 2^64-1 |
| 3 | `pqwrap` key-set writer (`newHeader`) | recipient count into one byte | `math/big` count read back from the header equals the number of slots written; counts above `MaxRecipients` are refused, never wrapped at 256 | proposed; needs a writer entry point that takes a recipient list |
| 4 | `store` `namedLockXactKey` / `namedLockKey` | 64-bit hash split into `hi`, `lo` int32 | `hi`, `lo` recombined with `math/big` as `hi<<32 | uint32(lo)` equals the 64-bit hash for every lock key; two different keys with different hashes never give the same pair | proposed; pure function, no storage |
| 5 | `storage` pool-size narrowing in `postgres_open.go` | native read pool size, int to int32 | configured size compared with the resolved `pgxpool` `MaxConns` as `math/big`; sizes above `MaxNativeReadPoolMax` refused before the narrowing | proposed; needs the validator and the conversion reachable from a test without a database |

## What this does not cover

- gosec G115 reports a conversion; it does not follow a value through arithmetic.
  Overflow in `a * b` before the conversion (the `statfs` rows are of that shape)
  is outside what the rule reports.
- Widening conversions and conversions of constants are not reported.
- Sizes, offsets and pagination bounds computed with plain `int` arithmetic never
  appear in a G115 list at all. A separate pass over `make([]T, n)`, slice
  expressions and `offset+limit` computations would be needed to cover them.
