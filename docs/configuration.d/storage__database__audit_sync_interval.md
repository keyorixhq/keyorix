### Audit sync interval on SQLite (`storage.database.audit_sync_interval`)

`storage.database.audit_sync_interval` (ADR-112 Amendment 8, Decision 1) bounds
how long a successful read-audit row committed at `audit_durability: standard`
on SQLite can wait before it is on disk. At `standard`, SQLite commits batches
of successful secret-value read audits on a `synchronous=NORMAL` connection
(Amendment 7); a background task fsyncs the database's `-wal` file at most this
often, and only while such rows are waiting, so an idle database does no work.
An OS crash or power loss can then lose up to about this long of read-audit
rows, as a tail of the hash chain; PostgreSQL's equivalent window is ~600 ms.

```yaml
storage:
  type: sqlite
  database:
    audit_durability: standard
    audit_sync_interval: 500ms
```

A Go duration; default `500ms`; allowed `10ms` to `5s`. Valid only with
`storage.type: local` or `sqlite` and `audit_durability: standard`: set
anywhere else it refuses to start. Config file only. The start-up `INFO` line,
`admin validate` and the posture report state the effective interval;
`GET /api/v1/system/info` reports the task under `security.audit_sync`; a
change between two starts is audited by the settings diff. Three failed syncs
in a row move audit to `strict` until restart (see
[`security/hardening-guide.md` §5a](../security/hardening-guide.md#5a-audit-durability-levels)).
