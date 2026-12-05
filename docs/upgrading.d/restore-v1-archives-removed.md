## admin restore no longer reads v1 backup archives (the --accept-unsigned-v1 flag is gone)

From the release that carries this note, `admin restore` refuses an archive in the retired v1 format
(physical, SQLite-only, written by `admin backup` before 2026-09-28) outright and changes nothing.
The `--accept-unsigned-v1` opt-in described in the section on v1 archives, and the v1 reader behind
it, were removed.

Why: a v1 archive carries no manifest signature. Restore chose its reader from the archive's own
`format_version`, so a signed v2 archive whose database file was edited and relabelled `format_version: 1`
skipped the signature check altogether (KFZ-2026-186). Keeping the reader behind a flag kept the
unsigned path alive for no remaining user.

Who is affected: only an operator who still holds a v1 archive. Restoring a v2 archive is unchanged.

What you see: `backup archive "<path>" is in the retired v1 format, which this binary no longer reads ...`.

What to do: restore the v1 archive with a release that still reads it (v0.97.x, or any release before
this note's) into an intermediate SQLite database, take a v2 backup there, and restore that with this
release. The first hop of the SQLite-era upgrade therefore needs that older binary, not this one.

When this note is folded: delete section 6zzf (its `--accept-unsigned-v1` flag never shipped; the
latest tag is v0.97.0), rewrite the first hop of section 3 to use a v0.97.x binary for the v1
restore, change the section 4 bullet "v1 archives still restore" to say they are refused, and change
"v0.95.0-v0.95.3 restores directly" to v0.95.2-v0.95.3 (v0.95.0 wrote v1, v2 starts at v0.95.2).
