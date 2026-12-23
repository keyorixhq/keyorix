# FINDING: `keyorix audit export --csv` wrote made-up columns for an event without event_type, timestamp or success

**Date:** 2026-12-21
**Component:** `cli/cmd` (`audit.go` — `runAuditExport`, `csvEventRow`)
**Status:** Fixed (branch `fzi-408/audit-export-csv-required-fields`)
**Regression test:** `TestAuditExportCSVRejectsEventMissingRequiredField` (`cli/cmd`)
**KFZ id:** KFZ-2026-252
**Severity:** Low

## Summary

The CSV path of `keyorix audit export` accepted any JSON object with a non-zero `id` as an
event. An event whose `event_type` or `timestamp` was absent or null was written with an empty
column that looks like real data, and an event whose `success` was absent or null was written
as `success=false`, i.e. the export claimed the action failed. An export is audit evidence, so
a row the server never stated must not appear in it (same rule as the refusal of `null`, `{}`
and scalar events). The real server always sends all three fields, so only a faulty or hostile
server (or proxy) could trigger it; no secret is disclosed and nothing is written outside stdout.

## Reproduction

`TestAuditExportCSVRejectsEventMissingRequiredField` serves a page whose second event lacks
(or nulls) each of the three fields in turn. Before the fix the export succeeded and wrote the
row; the oracle of `FuzzAuditExportHostileServer` (O5/invalid-event-accepted) reported the same
class from a fuzz input.

## Fix

`csvEventRow.EventType`, `Timestamp` and `Success` are pointers; an event where one is nil is
refused with the existing "cannot be decoded into the CSV columns" error (position of the
event only, never a field value), after the same flush-and-incomplete handling with a resume
point as any other decode failure. A present-but-empty `event_type` is still exported. The
NDJSON path is a deliberate pass-through of the server's object and is unchanged.

## Severity

Low: client-side validation of an export reply; the server (`AuditExportEntry`) never omits
these fields (no `omitempty`, `success` is always a concrete bool), so a correct export is
byte-for-byte unchanged (`TestAuditExportGoldenOutput`).
