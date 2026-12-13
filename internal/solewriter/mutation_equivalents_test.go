package solewriter

// Mutants that gremlins still reports on internal/solewriter after MUTANT-FLOORS-DEC-1
// (`GOMAXPROCS=2 gremlins unleash --workers 1 ./internal/solewriter`, without a Postgres
// DSN: 209 killed, 4 lived, 6 timed out), and why no test can kill them. A mutant that shows
// up and is NOT listed here is a new survivor. The 6 timed-out mutants (tracker.go:471, 520,
// 523, 535, 540 and 564) are loops that spin without allocating: gremlins ends them by its
// timeout and counts them as neither killed nor lived. Mutants that spin while allocating
// end the test binary through the heap guard in runaway_guard_test.go.
//
// EQUIVALENT (the mutated program behaves identically for every input):
//
//   - tracker.go:272:47  `len(t.UpdateIgnores) > 0` -> `>= 0`. onlySets with no columns is
//     always false (no SET target is allowed), so the guard only skips a parse.
//   - tracker.go:423:9  `j < 0` -> `j <= 0` after IndexAny(sql[i:], "\n\r") in the `--`
//     comment case. sql[i:] starts with "--", so a hit is at offset 2 or later; j is never 0.
//   - tracker.go:424:18  `j = len(sql) - i` -> `+` (INVERT_NEGATIVES and ARITHMETIC_BASE).
//     A comment with no line end runs to the end of the text; i += j then lands at or past
//     len(sql) either way, and the loop ends.
