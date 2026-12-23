- **INV-AUDITVERIFY-closed-segment-committed** Every row of a closed segment is committed byte
  for byte: the verifier re-reads the rows from `closed.from` through `closed.tail`, recomputes
  `rows_digest` over canonical row bytes v1 (every column, including columns outside the entry
  hash) and re-enumerates the breaks past the first one. A row count, digest, tail or break list
  that differs from the newest record committing to the segment reads BROKEN ("closed segment N
  changed after segment restart"), including a listed row rewritten after the restart and a row
  past the 1,000th listed break. Why: docs/adr-134-audit-segment-restart.md §5.1, §6.1 (F3, F5,
  F14). Guard: `TestRestart_UnhashedColumnEditedInClosedSegment_Broken`,
  `TestRestart_RowInBreakListRewrittenAfterRestart_Broken`,
  `TestRestart_RowPastBreak1000RewrittenAfterRestart_Broken`,
  `TestRestart_ClosedSegmentRowInsertedOrDeleted_Broken`, `TestRestart_EveryBreakListed`,
  `TestCanonRowV1_CoversEveryColumn` (restart_test.go, canon tests).
