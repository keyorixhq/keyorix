- **INV-HTTP-raw-storage-handle-allowlisted** Every production use of `(*core.KeyorixCore).Storage()`
  (the raw storage handle, which skips the core's authorization) is in a file listed in the allowlist
  with its exact uses (the storage method called on the handle, per use, with a count), a class (INFRA: no request caller; REQUEST-PATH: runs after an
  authorizer) and a reason, and has a row in `docs/raw-storage-handle-callsites.md` naming the
  authorizer and the refusal test. A new use is reviewed by adding its entry
  (`raw_storage_handle_allow_entry_<slug>_test.go`) and doc row. Why: AUTHZ-RAW-STORAGE-AUDIT-1
  (#6184), 59 uses in 41 files audited, no gap. Guard: `TestRawStorageHandleUsesAreAllowlisted`
  (go/types, report-only until promoted, see `docs/guard-rollout.d`),
  `TestRawStorageHandleViolations_Cases`; refusal: `TestRawStorageHandleRoutesRefuseOtherProjectCallers`.
  Not covered: `_test.go` files, the operator module, reflection, and what a callee does with a
  handle it is passed (recorded as `passed to <callee>`; the callee's reads are not tracked).
