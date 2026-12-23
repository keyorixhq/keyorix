- **INV-AUDITVERIFY-purged-break-never-valid** An authenticated v4 retention anchor carries
  a purged break (#5926): a retention purge removed rows of a chain that did not verify.
  While it does, `Verify` reads BROKEN, with or without an external anchor, with
  `FirstBrokenID` set to the anchor's first broken id and the reason `PurgedBreakReason`
  (word for word `internal/core.purgedBreakReason`). The v4 canonical bytes and value
  (`retentionAnchorCanonicalV4`, `EncodeRetentionAnchorV4`) are byte-identical to
  internal/core's (INV-AUDITVERIFY-03). The signature covers the break, and a malformed
  break makes the value unparseable (treated as no anchor, so the walk needs genesis).
  Why: #5926. Guard: `TestPurgeAfterBreak_*` (SQLite and Postgres),
  `TestPurgedBreakV4_ExactByteFormat`, `TestPurgedBreakV4_RoundTripAndMalformed`.
