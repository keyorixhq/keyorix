# Auth state machine transport differential: accepted differences, one file per row

Read by `server/http/auth_fsm_transport_test.go`; `docs/fuzzing/transport-diff.md` explains the columns.

## Adding or removing a row

- One file per row, holding exactly one line of six tab-separated fields:
`pair`, `input`, `reference output`, `other output`, `class` (`intended`, `known-open` or `artefact`), `citation`.
- The file name is `<pair>__<input>__<reference>__<other>.tsv`, where `reference` and `other` are the
output columns with every character outside `[A-Za-z0-9]` replaced by `-`. The loader rejects a file whose
name does not match its row, so one key cannot sit in two files.
- The citation is one line a reviewer can check (issue or PR number and the mechanism).
- Removing a difference deletes its file in the same PR. Never edit another PR's file.
- Files that do not end in `.tsv` (this README) are ignored.
