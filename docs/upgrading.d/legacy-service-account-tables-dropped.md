## Legacy service-account tables are dropped (`api_clients`, `api_tokens`)

This release drops the `api_clients` and `api_tokens` tables at startup
(#2541, [ADR-113](../adr-113-retire-legacy-service-accounts.md)). They held
the legacy admin-managed service accounts, which have not authenticated
anything since v0.87.0; machine identities replace them. Schema epoch is now
20 (floor 16).

**If both tables are empty** (the normal case, and what the
`service_accounts_purge_v1 = empty` row in `system_metadata` recorded on
earlier releases): nothing to do. The first start drops both tables and that
row in one transaction.

**If either table still holds rows** the server refuses to start (exit 78),
and `keyorix-server admin migrate` refuses the same way, with both counts.
Nothing is changed. Back up the database, then delete the rows and start
again:

```sql
DELETE FROM api_tokens;
DELETE FROM api_clients;
```

Earlier releases logged `WARNING: legacy service-account tables are not
empty` at every start on such an install.

**Rotation before the first start.** DEK rotation, its preview and the AAD
upgrade refuse on a database that still has either table, before writing a
key file or a row. Start a server of this release once (or run
`keyorix-server admin migrate`), then rotate.

**Restoring an older backup.** An archive made by an earlier release carries
both tables. `keyorix-server admin restore` skips them, prints
`Not restoring table api_tokens (N row(s)) ...` for each before writing
anything, and restores everything else.

**Rolling back.** A binary of epoch 16–19 starts against the upgraded
database and re-creates both tables empty; the next start of this release
drops them again.
