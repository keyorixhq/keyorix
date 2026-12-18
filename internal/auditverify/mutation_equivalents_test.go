package auditverify

// Mutants that gremlins still reports on internal/auditverify, and why no test can
// kill them. Last full run: MUTATION-SURVIVORS-1, 2026-12-18, origin/main 7beb3c6c3
// (`GOMAXPROCS=2 gremlins unleash --workers 2 --timeout-coefficient 10 ./internal/auditverify`,
// no Postgres DSN): 593 killed, 30 lived, 107 not covered. 23 of the 30 are killed by
// mutation_survivors_anchor_internal_test.go and mutation_survivors_anchor_dir_test.go
// (each test names its mutants; shown red against each mutant applied with
// scripts/mutation-testing/survivor-fuzz/mutate, not re-measured by a full run). The
// seven below are what is left, plus sqlite_wal_copy.go:157:37, which that run counted
// as killed but which lives (see its entry), so a full run should report these eight
// lived. Line numbers are those of that run. A mutant that shows up and is NOT listed
// here is a new survivor.
//
// EQUIVALENT (the mutated program behaves identically for every input):
//
//   - verify.go:462:44  `len(seals.recs) > 0` -> `>= 0` in `seals.authenticated &&
//     len(seals.recs) > 0`. authenticated is set only after ParseSeals returned at
//     least one record (ParseSeals rejects an empty value).
//   - seal.go:241:80  `i > 0` -> `>= 0` in sealShapeValid. At i == 0 prev is 0, so
//     `g.LastGoodID < prev` is false.
//   - anchor_dir_verify.go:116:12  `o > 0` -> `o >= 0` in anchorDirNewer. The line runs
//     only inside `o != 0`, where `o >= 0` and `o > 0` agree.
//   - sqlite_wal_copy.go:109:51  `avail < need` -> `<=`: the two differ only when the free
//     space equals the bytes needed to the byte, which a test cannot arrange on a real
//     filesystem.
//   - sqlite_wal_copy.go:139:7  `a > math.MaxInt64-b` -> `>=`: at equality a+b is exactly
//     math.MaxInt64, the value the saturated branch returns.
//   - sqlite_wal_copy.go:154:11  `bsize <= 0` -> `< 0`: a zero block size is not reported
//     by any filesystem the tests can create.
//   - sqlite_wal_copy.go:157:15  `st.Bavail > MaxInt64/bsize` -> `>=`: differs only at
//     exactly 2^63/bsize free blocks.
//   - sqlite_wal_copy.go:157:37  `MaxInt64/bsize` -> `MaxInt64*bsize`: the product wraps to a
//     huge unsigned value, so the branch is still taken only for a free-block count no
//     filesystem reports (about 2^51 blocks or more). The 2026-12-18 run reported it
//     KILLED, but applied alone with scripts/mutation-testing/survivor-fuzz/mutate it
//     passes the whole package suite, so that kill was spurious.
//
// No longer survivors in the 2026-12-18 run (listed here before): db.go:104:9 and
// verify.go:528:22 (now :588:22), both KILLED.
