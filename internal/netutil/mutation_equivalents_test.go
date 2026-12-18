package netutil

// Mutants that gremlins still reports on internal/netutil after MUTANT-FLOORS-DEC-1
// (`GOMAXPROCS=2 gremlins unleash --workers 1 ./internal/netutil`: 185 killed, 13 lived;
// MUTANT-SEC-TAILS-1 re-measured it with `--workers 2 --timeout-coefficient 10`: 191 killed,
// 13 lived, 24 not covered, 4 timed out, 93.63%, the same 13 at the same lines;
// MUTATION-SURVIVORS-1 re-measured it on 2026-12-18 at origin/main 7beb3c6c3 with the same
// flags: 197 killed, 13 lived, 34 not covered, 4 timed out, 93.81%, the same 13 with
// mysqlguard.go shifted by later edits; the lines below are those of that run),
// and why no test can kill them. The expected leftover set is exactly the list below;
// a mutant that shows up and is NOT listed here is a new survivor and needs an assertion.
//
// EQUIVALENT (the mutated program behaves identically for every input):
//
//   - mysqlguard.go:184:12  `f.pos < f.want` -> `<=`. At pos == want the capture count
//     `min(take, want-pos)` is 0, so the copy moves nothing.
//   - mysqlguard.go:185:25  `f.want-f.pos` -> `f.want+f.pos` (INVERT_NEGATIVES and
//     ARITHMETIC_BASE). The count only feeds copy(f.head[f.pos:], p[:c]), whose
//     destination holds head-pos bytes. want is 1 (a command byte, pos is 0 there) or
//     min(plen, 32), so any extra bytes copied are the packet's own bytes at their own
//     offsets, or are cut off by the destination length.
//   - mysqlguard.go:191:13  `f.want > 0` -> `>=`. With want == 0 the next operand
//     `before < f.want` is already false.
//   - mysqlguard.go:328:10  `end >= f.plen` -> `>` in okPacket. At end == plen the loop
//     adds the size of a stale head byte and the length check that follows
//     (`f.plen < end+2`) fails the same packet with the same error; end stays at most
//     19, below the head capacity, so the stale read cannot go out of range.
//   - mysqlguard.go:390:7, mysqlguard_tls.go:152:8, :200:8  `n > 0` -> `n >= 0` before
//     scanning n bytes. Scanning zero bytes is a no-op (and a zero-byte TLS write sends
//     nothing).
//   - mysqlguard_tls.go:205:49  `werr != nil` -> `== nil` after t.local.Write. With a nil
//     error the branch calls t.fail(nil), which stores nothing; a real write error only
//     happens once t.err is already set.
//   - mysqlguard_tls.go:246:8  `d <= 0` -> `d < 0` in waitLocked. At d == 0 the timer
//     fires at once and the wait ends with the same deadline error on the next pass; the
//     two differ by one nanosecond, which no test can pin.
//   - respguard.go:184:16  `i = len(p) - 1` -> `len(p) + 1` (INVERT_NEGATIVES and
//     ARITHMETIC_BASE). Both values end the feed loop after the i++ of the for statement.
//   - respguard.go:249:7  `n > 0` -> `n >= 0` before feeding n bytes. Feeding zero bytes
//     is a no-op.
