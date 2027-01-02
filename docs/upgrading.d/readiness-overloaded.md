## /readyz can report a replica overloaded when the admission limit is on (schema epoch 23)

Nothing changes while `server.admission.enabled` is `false`, the default: `/readyz` still reports
only whether the database answers.

- The upgrade adds the table `replica_presence` and moves the schema epoch from 22 to 23. The
  compatibility floor stays 16, so a rolling upgrade from an epoch 16 to 22 binary works; an older
  replica never reads the table and its `/readyz` never reports overloaded. Rolling back to a
  binary below the floor still needs a pre-upgrade backup
  ([upgrade-rollback.md](../operator/upgrade-rollback.md)).
- With `server.admission.enabled: true`, `/readyz` answers
  `503 {"status":"not_ready","reason":"overloaded"}` after sustained refusals: refusals in each of
  the last 10 seconds, with at least 5% of the admission decisions in that window refused. It
  answers `200` again after 15 seconds with no refusal and fewer requests in flight than half of
  `server.admission.max_in_flight`. A load balancer or Kubernetes readiness probe then routes new
  traffic away from that replica for that time. `/health` (liveness) never reflects load.
- A replica never reports overloaded as the only live replica, and never on SQLite. On PostgreSQL
  each replica writes its `replica_presence` row every 5 seconds, and a replica switches to
  overloaded only if, counting itself, fewer than half of the live replicas are then overloaded.
  With 2 replicas neither switches. If that decision takes longer than 200 ms, or the database
  cannot be reached, the replica stays ready. Each presence write checks the same rule again: an
  overloaded replica goes ready within 5 seconds once replicas have gone away and it would no
  longer be allowed. A replica that shuts down cleanly deletes its row; one that is killed still
  counts as live for up to 15 seconds.
- New metrics `keyorix_readiness_overloaded` (0 or 1) and
  `keyorix_readiness_overload_transitions_total{to="overloaded"|"ready"}`.

Details: [api-rate-limits.md](../operations/api-rate-limits.md), ADR-142 section 8.
