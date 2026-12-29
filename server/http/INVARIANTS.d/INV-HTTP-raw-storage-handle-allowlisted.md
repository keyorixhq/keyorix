- **INV-HTTP-raw-storage-handle-allowlisted** Every production use of `(*core.KeyorixCore).Storage()`
  (the raw storage handle, which skips the core's authorization) is in a file listed in the allowlist
  with its exact number of uses, a class (INFRA: no request caller; REQUEST-PATH: runs after an
  authorizer) and a reason, and has a row in `docs/raw-storage-handle-callsites.md` naming the
  authorizer and the refusal test. A new use is reviewed by adding its entry
  (`raw_storage_handle_allow_entry_<slug>_test.go`) and doc row. Why: AUTHZ-RAW-STORAGE-AUDIT-1
  (#6184), 59 uses in 41 files audited, no gap. Guard: `TestRawStorageHandleUsesAreAllowlisted`
  (go/types, report-only until promoted, see `docs/guard-rollout.d`),
  `TestRawStorageHandleViolations_Cases`; refusal: `TestRawStorageHandleRoutesRefuseOtherProjectCallers`.
  Not covered: `_test.go` files, the operator module, reflection, and which storage method an
  allowlisted use calls (a different read in the same file at the same count passes).
