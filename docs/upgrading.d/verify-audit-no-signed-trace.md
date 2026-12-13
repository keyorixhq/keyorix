## `admin verify-audit` with a key and nothing signed: INDETERMINATE (exit 2)

Nothing changes for a server that has started with its key: its first audit tick signs the
trail (checkpoint, high-water mark, verification state), and `admin verify-audit` with the
key reads VALID as before.

With the checkpoint key supplied, a non-empty trail that nothing signed in the database
authenticates now reads INDETERMINATE (`no_signed_trace`, exit 2) instead of VALID. You see it for:

- a database no keyed server has started on yet (built only with `admin` commands or a
  generator), or one whose checkpoints are turned off;
- the automatic verify-audit after `admin restore` of such a database, or of an older
  unsigned backup: the restore prints `INDETERMINATE` and does not fail; the first server
  start signs the trail, and verify-audit reads VALID from then on;
- a database whose checkpoints, high-water mark and verification state were deleted.

Scripts that treat any non-zero exit of `admin verify-audit` as BROKEN should test for
exit 1 (BROKEN) and handle 2 (INDETERMINATE). To prove such a trail, verify it against an
external anchor with `--anchor <file>` or `--anchor-dir <dir>`.
