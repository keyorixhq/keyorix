### Internal
- **`binary-readback.sh keys` reads trust-key lines that end in `@YYYY-MM-DD`.** A key line in
  `deploy/trust/*.pub` may carry the last day (UTC) the key is trusted. The release readback now
  compares those lines exactly as embedded, and refuses an embedded suffix that is empty, not
  zero-padded, not a calendar day or not a date (`readbackkeys` exits 2 naming the key id and the
  suffix, never the key value). Lines without a suffix behave as before. `deploy/trust/README.md`
  describes the suffix. Test: `TestBinaryReadbackKeysReadsOnlyEmbeddedLists` (`scripts/release`).
- **Security-closures rows for the TRUST-HARDEN-1 weak-key and release-image tests**
  (`docs/security-closures.d/TRUST-HARDEN-1-*.tsv`).
