### Testing

- Add `FuzzSASTCrypto_e30db6e3958b`, a sast2fuzz-derived fuzz harness for
  `auditEntryHashOver` (`internal/storage/store/local_audit_chain.go:252`),
  the audit hash-chain link CodeQL flags as `go/weak-sensitive-data-hashing`.
  The function already carries an in-code suppression and a documented
  rationale for SHA-256 being correct there; the harness instead checks
  encoding injectivity of (prevHash, tail) with head held at the fixed
  values writers pass (nil for v2 rows, the v3 and v4 tag constants), by
  re-splitting the same bytes at a fuzzed boundary; it keeps no state
  between runs, so any failure replays from its saved corpus file.
