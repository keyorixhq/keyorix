- **INV-AUDITVERIFY-purge-never-inside-closed-segment** An authenticated retention anchor whose
  row lies inside a closed segment (after its first row, at or before its tail) reads BROKEN: a
  purge removes whole closed segments only. After whole segments are purged the anchor's purged
  count must account for at least their recorded rows, and the certified count is the unpurged
  closed segments' rows plus the current segment's chained rows plus the purged count. Why:
  docs/adr-134-audit-segment-restart.md §6.1, §10.1 (F1, F10). Guard:
  `TestRestart_PurgeCutIntoClosedSegment_Broken`, `TestRestart_CountAfterWholeSegmentPurge_Matches`
  (restart_test.go).
