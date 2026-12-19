### Documentation

- ADR-122 Amendment A (Proposed): a site replica on PostgreSQL as well as on SQLite. It states the
  feed-apply contract both engines must meet (one transaction, idempotent, forward-only
  numbering, acknowledgement, one applier enforced by the database), which sites need
  PostgreSQL and what they get from it, the KEK on a multi-node site, a re-assessment of
  PostgreSQL logical replication (still not chosen), subset enforcement without row-level
  security, audit and published anchors on a PostgreSQL site, and the first buildable slice
  (SQLite site, centre as the only writer). Design only; the decisions it raises are listed for
  approval.

### Testing

- No code change. The amendment lists the red-first tests and the engine-parametrised contract
  suite that the implementation sessions must land.
