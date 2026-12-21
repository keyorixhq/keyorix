# targetgap allowlist: one file per Fuzz function

Fuzz functions that are deliberately NOT in `scripts/fuzzing/targets.d`. `TestEveryFuzzFunctionIsInTheTargetList`
fails on a Fuzz function that is in neither place, and on a row naming a function that is gone. It was one flat
TSV; a shared list compared with a scan of the whole repo fails the merge queue for PRs that are green alone
(GUARD-COLLISION-NOV-1), so each entry is its own file.

- One file per function, holding exactly one row: `<pkg-dir>|<FuzzName><TAB><reason>`.
- The file name is the key with `/` and `|` replaced by `__`, plus `.tsv`:
  `internal/dynamic|FuzzTaintAdminDSN` lives in `internal__dynamic__FuzzTaintAdminDSN.tsv`. The loader rejects any
  other name, so a key cannot sit in two files.
- The reason is at least 10 characters and says why the rig must not run it.
- Deleting a function (or listing it in `targets.d`) deletes its file in the same PR. Never edit another entry's file.
- Files that do not end in `.tsv` (this README) are ignored.
