## Legacy service-account tables are checked at every start

The service-account API was removed in v0.87.0, and no authentication path has accepted a service-account
client or token since. The `api_clients` and `api_tokens` tables are kept only so a database that still
has rows from an older release keeps migrating and rotating keys. At every start the migration counts the
rows of both tables (one `COUNT` each, inside the migration, which PostgreSQL serialises across replicas with an advisory lock,
so two replicas starting together are safe) and records the result in `system_metadata`:

| Rows | What you see | `system_metadata` key `service_accounts_purge_v1` |
|---|---|---|
| none in either table | nothing | set to `empty` |
| any row in either table | one log line starting `WARNING: legacy service-account tables are not empty`, with the row count of each table (never row contents) | removed |

The start never fails because of this and no row is changed or deleted. Nothing is required of you. If the
warning appears, take a backup, review the rows and, if you do not need them, delete them with
`DELETE FROM api_tokens; DELETE FROM api_clients;`; the next start then sets the marker. Once the marker
reads `empty`, the database holds no API tokens or API clients, so the key-rotation rows and the
`upgrade-aad` step for them do not apply to it.

The marker is re-evaluated on every start, so restoring an old backup that carries rows clears it again.
The models and the key-rotation sweep for these tables are still shipped; they are removed in a later
release only for installs whose marker reads `empty`.
