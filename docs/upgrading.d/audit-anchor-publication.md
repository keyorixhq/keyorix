## Published audit anchors (`audit.anchor_publication.dir`, off by default)

Nothing changes on upgrade: the key is off by default, and a server without it starts and
verifies as before. On PostgreSQL, `admin validate --posture` now prints one informational
line while it is off: `audit anchor publication is off: a whole-trail rollback is not detected`.

To turn it on, create a directory outside the database's backup and snapshot set (on
Kubernetes, a volume every replica mounts), set `audit.anchor_publication.dir` to it and
restart. The first start on an existing trail publishes an anchor for the newest checkpoint
and writes one `system.audit_anchor_publication_enabled` audit event; with no checkpoint yet,
both follow the first checkpoint. From then on:

- a missing or unreadable directory refuses the start (it is not treated as empty);
- an empty directory reads BROKEN, because the trail holds the event;
- a rollback of the whole trail below the newest anchor reads BROKEN on the next start, in
  `audit verify` and in `admin verify-audit --anchor-dir <dir>`.

To turn it off again, remove the key. The event stays in the trail; a later start with the
key set and an empty directory then reads BROKEN, so copy the old anchors back first.
Details: [audit.anchor_publication.dir](../configuration.d/audit__anchor_publication__dir.md).
