- **INV-STORE-audit-genesis-only-with-its-record** A version 4 row exists only with the
  authenticated restart record that names it: the restart transaction writes both or neither, and
  a version 4 row with no record naming it reads broken offline (`auditverify`) and online (a walk
  seeded at a version 4 row the newest record does not name, `pinAuditGenesisSeed`). Why:
  docs/adr-134-audit-segment-restart.md §4.4 step 1, §5 (#4824). Guard:
  `TestAppendAuditSegmentRestart_BothOrNeither`, `TestRestart_Version4RowWithoutRecord_Broken`
  (`internal/auditverify`), `TestRestartGenesisSeed_Pinned` (`internal/core`).
