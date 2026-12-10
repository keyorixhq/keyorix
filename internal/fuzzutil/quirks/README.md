# quirks: known library quirks for round-trip fuzz oracles

A round-trip oracle ("render, parse back, compare") sometimes has to accept a
behaviour of a third-party library that is a defect or a limit of the library,
not of keyorix. Those exemptions live here, once, instead of as a private copy in
each harness. A copy that lags behind is a false positive waiting to happen
(KFZ-2026-175, 177, 180, 182, 194, 201, 217).

`quirks.All` is the table. Each `Entry` has an ID, the library and version range,
a one-line description, references (upstream issue or PR, the KFZ registry
records) and the predicates that implement it. The predicates are in `predicates.go`;
each one's doc comment ends with `Entry <ID>`.

## Adding a quirk

1. Add an `Entry` to `All` (`quirks.go`) with its reference (`Refs`, a GitHub
   URL) and its registry record (`KFZ`). A quirk with no reference is not added.
2. Add the predicate to `predicates.go`, as narrow as the observed shape allows,
   and end its doc comment with `Entry <ID>`.
3. Add the expiry test: a function in `quirks_test.go`, registered in the
   `stillTrue` map under the same ID, that drives the real library and returns a
   non-empty reason when the quirk is gone. Scan a range of inputs rather than
   pinning a width or an offset the library may change.
4. Add red/green fixtures for the predicate in `predicates_test.go`: the record
   shape (built from parts, never copied from a record) is missed by the old
   pattern and matched by the new one, plus a near miss that must not match.
5. Call the predicate from the oracle. Do not widen an oracle with a private
   exemption; if it needs one, it is an entry here.

`TestTableIsComplete` fails on an entry without a reference, an expiry test or a
predicate that names it.

## When an expiry test goes red

The library no longer misbehaves, or no longer in that shape. Delete the entry,
its predicate, its `stillTrue` check and every use (`rg 'quirks\.'`), then run
the fuzz oracles over their corpus. Do not edit the check until it passes again:
a quirk that no longer reproduces is a stale exemption, and a stale exemption
hides real defects of the same shape.

Imported from test code only (see `../INVARIANTS.md`).
