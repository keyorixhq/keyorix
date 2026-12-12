package auditverify

// Mutants that gremlins still reports on internal/auditverify after MUTANT-SEC-TAILS-1
// (`GOMAXPROCS=2 gremlins unleash --workers 2 --timeout-coefficient 10 ./internal/auditverify`,
// no Postgres DSN: 500 killed, 14 lived before the MUTANT-SEC-TAILS-1 tests; the six that
// a test can kill are no longer listed), and why no test can kill the rest. Line numbers
// are those of that run. A mutant that shows up and is NOT listed here is a new survivor.
//
// EQUIVALENT (the mutated program behaves identically for every input):
//
//   - db.go:104:9  `err != nil` after sql.Open("pgx", ...) in OpenPostgres. sql.Open
//     fails only for an unregistered driver name or, for a driver.DriverContext, when
//     the driver's OpenConnector fails. The pinned pgx stdlib's OpenConnector never
//     fails (it stores the DSN and defers the parse to Connect), so the branch is
//     unreachable: a malformed DSN, like every connection error, fails in the Ping
//     that follows. A pgx whose OpenConnector parsed the DSN would make the branch
//     reachable. Pinned by TestOpenPostgres_MalformedDSNFailsInPingNotOpen.
//   - verify.go:402:44  `len(seals.recs) > 0` -> `>= 0` in `seals.authenticated &&
//     len(seals.recs) > 0`. authenticated is set only after ParseSeals returned at
//     least one record (ParseSeals rejects an empty value).
//   - seal.go:241:80  `i > 0` -> `>= 0` in sealShapeValid. At i == 0 prev is 0, so
//     `g.LastGoodID < prev` is false.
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
//     filesystem reports (about 2^51 blocks or more).
//
// COVERED LATER (added after the last full run; argued, not re-measured by gremlins):
//
//   - verify.go:528:22  `chainedEvents == 0` negated, before the sanctioned-purge override of
//     a sealed gap's last-good neighbour: pinned by
//     TestVerify_SealedGapResumeRowIsTheFirstRowAfterASanctionedPurge, which expects SEALED
//     where the mutant reads BROKEN ("the rows around sealed gap").
