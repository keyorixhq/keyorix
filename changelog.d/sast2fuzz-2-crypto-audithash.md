### Testing

- Add `FuzzSASTCrypto_e30db6e3958b`, a sast2fuzz-derived fuzz harness for
  `auditEntryHashOver` (`internal/storage/store/local_audit_chain.go:252`),
  the audit hash-chain link CodeQL flags as `go/weak-sensitive-data-hashing`.
  The function already carries an in-code suppression and a documented
  rationale for SHA-256 being correct there; the harness instead checks
  encoding injectivity of (prevHash, tail) with head held fixed at the real
  v3 constant, since that is the shape the only production caller ever
  passes.
