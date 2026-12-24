- **INV-GRPC-write-oracle-exemptions-real-schema** Every column-scoped entry of the
  gRPC fuzzers' write oracle (`bestEffortSideEffectTables` with `onlyColumns`, shared by
  `FuzzGRPCProtoreflectInvariants` and `FuzzGRPCProtobufGrammarWireInvariants`) holds on
  the REAL fuzz-world schema, product triggers included: an UPDATE of only the exempt
  columns is not counted for a principal the entry covers, while an UPDATE that also
  changes a caller-set column, or one made by a principal the entry does not cover, is
  still counted. Columns a product trigger rewrites after another UPDATE of the same row
  (`secret_nodes.cache_epoch`) are declared in `triggerMaintainedColumns` and judged with
  the statement that caused them. Why: the oracle's own red/green tests used a hand-made
  table without the `cache_epoch` trigger, so from 2026-10-11 a read-only max_reads value
  read (`GetSecretValue`) was reported as an unexplained `secret_nodes` write in long
  fuzz runs. Guard: `server/grpc/protoreflect_secret_value_writes_test.go:TestPRWorldColumnScopedExemptionsHoldOnRealSchema`
  and `TestGetSecretValue_MaxReadsReadByReadOnlyChangesOnlyReadCount` (same file).
  Not covered: a product trigger on a table with a plain (non-column-scoped) exemption or
  with no exemption; those writes are counted as usual.
