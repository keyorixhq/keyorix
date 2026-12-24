## Audit responses carry a notice once the chain was restarted (ADR-134)

Nothing changes for a chain that was never restarted: no response carries a new field, a new
line or a banner. A segment restart cannot be written in this release (`admin audit
restart-chain` plans only; `--confirm` refuses), so this applies once a release that can write it
is installed. What this release adds is the reading side:

- `GET /api/v1/audit/logs`, `/audit/search`, `/audit/export`: a field `data.integrity_notice`
  (`message`, `segments[]`, `unauthenticated`) when the seal row holds a restart record.
- `GET /api/v1/audit/export.csv`: a first line `# <message>`. A consumer that expects the header
  on line 1 must skip lines that start with `#`.
- `keyorix audit logs|search|export`: one line `audit integrity notice: ...` on stderr.
- The web Audit log page: a banner; its own CSV download carries the same first line.
- The evidence pack (`keyorix compliance export`): `segments[]` and `integrity_notice`.

A response that cannot read the seal row is HTTP 500, not a response without the notice.

Still to come with the write: the `RESTARTED` verdict and exit code 7 in `keyorix-server admin
verify-audit` and `keyorix audit verify`, and the online status `restarted`. Upgrade every
replica and every CLI before the first start after a segment restart: an older binary reads a
restarted chain `BROKEN` and does not print the notice.
