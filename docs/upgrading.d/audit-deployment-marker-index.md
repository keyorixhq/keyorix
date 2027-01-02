## One more audit index, built on the first start

The first start of this release builds `idx_audit_events_deployment_bound`, a partial index
that holds only the audit deployment binding markers (`system.audit_deployment_bound`, one row
per mint). Every start reads the newest marker; without this index that read walked the whole
audit trail, which made each start slower as the trail grew.

The build runs once, through the same step as the other audit list indexes: a plain `CREATE
INDEX` before the server listens on SQLite, `CREATE INDEX CONCURRENTLY` on PostgreSQL (audit
writes continue; with more than about 200k rows it runs in the background after the server
starts, and until it is valid the marker read works as before, only slower). It reads every
audit row once. Measured on SQLite on a laptop NVMe disk with 800k rows: 3.9 s. The log shows
`audit index build: creating idx_audit_events_deployment_bound ... done in <d>`; expect a
multiple of that time on slower disks. Later starts find the index and do nothing.

Writes are unchanged in practice: an audit event of any other type is not added to the index.
An older binary started against the upgraded database ignores the index.
