## Audit purge and KEK changes refuse while a segment restart is unfinished

A segment restart (`keyorix-server admin audit restart-chain --confirm --plan <digest>`) that
stopped part way reads `BROKEN` and names its record digest. From this release, while it is
unfinished:

- `POST /api/v1/admin/jobs/purge-audit-logs` (the retention purge, also when a scheduler calls it)
  returns **409** with a message naming `admin audit restart-chain --resume-seal <digest>`, and
  deletes no audit rows. Before, it ran.
- `keyorix-server admin encryption rotate-kek` and `admin encryption migrate-provider` fail with
  the same message before any key file is written: `dek.key`, `kek.salt` and the configuration are
  unchanged and no backup is left. Before, they ran, and the record could no longer be completed
  under the new key.

What to do: stop the server and run `keyorix-server admin audit restart-chain --resume-seal
<digest> --recovery-key -` with the digest from the message, then repeat the purge or the key
change. A scheduled purge that gets 409 can simply be retried on its next run after the resume.
Nothing changes for a deployment without an unfinished restart.
