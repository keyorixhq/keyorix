- **INV-FUZZUTIL-quirk-entry-is-cited-tested-and-expires** Every entry of `quirks.All`
  (`internal/fuzzutil/quirks`) carries a checked `Citation` (an RFC section, a GitHub
  URL, or exactly `TODO-CITATION`), a KFZ record, a still-reproduces check that drives
  the real library and fails with "Delete this exemption" when it stops misbehaving, and
  a positive and a negative predicate test that exist and mention every predicate it
  uses. Why: a round-trip oracle with a private or uncited exemption lags the library
  and either hides a real defect of the same shape or raises false positives (KFZ-2026-175,
  177, 180, 182, 194, 201, 217; the SSO oracle's own copy of the spare-bits waiver also hid
  CR/LF in a signature, KFZ-2026-174). Guard: `TestTableIsComplete` and `TestQuirkStillTrue`
  in `internal/fuzzutil/quirks/quirks_test.go`; red proof `TestCheckEntryRejectsIncompleteEntries`
  (and a deliberately incomplete entry added to `All` fails the build, 2026-12-12). NOT
  covered: that an oracle calls the predicate, or only for its shape; that a Citation says what
  the entry claims (only its form is checked).
