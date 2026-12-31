# internal/faultstorage invariants

Read this before changing anything in `internal/faultstorage` — the test-only
fault-injection wrapper around `storage.Storage` and its generator (`./gen`).

Format: `INV-FAULTSTORAGE-NN <rule>. Why: <source>. Guard: <test> | UNGUARDED (#issue)`.

- **INV-FAULTSTORAGE-01** `FaultyStorage` implements every `storage.Storage` method
  explicitly and does not embed `storage.Storage`, so a new interface method without a
  wrapper is a build failure, never a silently un-faultable method. Why: package doc in
  `faultstorage.go`; `gen/main.go` doc. Guard: `var _ storage.Storage = (*FaultyStorage)(nil)`
  in `faultstorage.go` (go build).
- **INV-FAULTSTORAGE-02** The committed `faulty_storage_generated.go` is byte-for-byte the
  output of `./gen` over the current interface source — no hand edits, no hand-merged
  conflict resolutions (on a conflict: take main's version, then `go generate
  ./internal/faultstorage/`; see `README.md`). Covers the compiling-but-stale cases the
  build cannot: a hand-edited wrapper body, reordered methods, changed parameter names.
  Guard: `generated_fresh_test.go` (`TestFaultyStorageGenerated_IsFresh`).
- **INV-FAULTSTORAGE-03** The generator's output is deterministic for a given interface
  source and toolchain (sorted file, method and import order; no map iteration while
  emitting), so INV-FAULTSTORAGE-02 reports real drift rather than flaking. Guard:
  `gen/main_test.go` (`TestGenerate_IsDeterministic`). Does not cover cross-toolchain
  `go/format` differences.
- **INV-FAULTSTORAGE-04** A `KindEffectThenError` fault calls the `OnEffect` hook exactly
  once, after the real call returned (its effect landed, or committed for
  `WithTransaction`) and before the injected error is returned, outside the wrapper's
  lock; no other kind calls it. That is the instant a client can leave between a commit
  and its acknowledgement, which `server/faultops` cancel-after-effect cases use to cancel
  the request there. Why: FAULTOPS-CANCEL-1 (UNDELIVERED-TAILS-1 #6323 left "client gone
  after commit" guarded only by core tests). Guard:
  `oneffect_test.go` (`TestFaultyStorage_OnEffect_RunsAfterTheEffectBeforeTheError`: a
  generated method, `WithTransaction`, and `KindError` which must not call it).
