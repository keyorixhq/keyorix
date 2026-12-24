### Testing
- **gRPC fuzz write oracle judges secret_nodes updates on caller-set columns.** The
  protoreflect and grammar-wire fuzzers no longer report a read-only `GetSecretValue` on a
  `max_reads` secret as an unexplained `secret_nodes` write: the `cache_epoch` stamp the
  metadata-cache trigger raises after every row update is declared as trigger-maintained
  and left out of the column-scoped count. Every column-scoped exemption is now checked
  against the real fuzz-world schema with its triggers
  (`TestPRWorldColumnScopedExemptionsHoldOnRealSchema`).
