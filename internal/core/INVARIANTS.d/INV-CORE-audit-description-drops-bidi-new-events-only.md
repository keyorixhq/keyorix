- **INV-CORE-audit-description-drops-bidi-new-events-only** `sanitizeAuditText`, which
  cleans every audit `Description` written in `internal/core` (and the client-origin note and
  agent claim text folded into one), drops the Unicode bidirectional formatting characters
  (`textsafety.IsBidiFormatting`: U+202A-202E, U+2066-2069, U+200E, U+200F, U+061C) as well as
  control characters, so a stored description reads in the order its characters are stored.
  Scope: events written from this version on. Rows already in the chain are never rewritten
  or migrated, and no verifier re-sanitizes a stored description: the server walk
  (`VerifyAuditChain`), the offline `admin verify-audit` (`auditverify.ComputeEntryHash`), the
  repair, retention-anchor and checkpoint paths hash the stored bytes, so rows written before
  the change, which may still hold these characters, keep verifying, and an older server
  verifies rows written by a newer one. The hashed fields, the hash encoding and the chain
  order are unchanged. Guard: `audit_sanitize_bidi_test.go` —
  `TestSanitizeAuditText_DropsBidiFormatting` (each rune; right-to-left letters kept),
  `TestAuditDescription_StoredRowHasNoBidiFormatting` (the real writer's stored row),
  `TestAuditChain_RowsWrittenBeforeBidiDropStillVerify` (a chain interleaving rows written
  with the previous sanitizer and with this one verifies through `VerifyAuditChain`, the server
  and the offline hash, and after a signed checkpoint) and
  `TestAuditChain_RowsWrittenBeforeBidiDrop_TamperDetected` (one changed byte of an earlier row,
  and removing its bidi characters after the fact, both break verification at that row).
  Not covered: audit rows written outside `internal/core` that do not pass through
  `sanitizeAuditText`, and the `Diff` column.
