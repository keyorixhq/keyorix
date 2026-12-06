### Security

- A secret's access schedule set (`PUT /api/v1/secrets/{id}/schedule`) now writes its `secret.schedule_set` audit
  row inside the same transaction as the change. Before, the row was written after the commit and a refused
  write was dropped. The first schedule of a secret only narrows when it can be read (a secret with no schedule
  is readable at any time), so it is never blocked by the audit log: its row is queued and backfilled if the log
  refuses it. Replacing an existing schedule may widen the window, so during an audit outage it is refused with
  `503 audit_unavailable` and nothing changes (#5207).

### Testing

- `TestEmptyMeansOpenCreatePaths_DeclaredModeHolds` lists every set whose absence leaves something open to
  everyone (Connect ref-grants, secret access schedules, SoD policies, legal holds) with its create path and
  audit mode, and fails on an unclassified model, an unclassified `if len(x) == 0 { return true` reader, or a
  create that does not behave as declared during an audit outage (#5207).
