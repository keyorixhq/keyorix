## Replica registry: an audit purge is refused while an older replica runs (schema epoch 22)

This release adds the `server_replicas` table (schema epoch 22, floor unchanged at 16). Every server
process registers itself there at start (a random replica id, its build version, its schema epoch,
when it started) and refreshes the row every 15 seconds. The audit purge
(`POST /api/v1/admin/jobs/purge-audit-logs`) reads it and refuses, with HTTP 409 `ConflictError` and
nothing deleted, while another replica that beat within the last 60 seconds runs an older build (a
lower schema epoch, or, at the same epoch, an older release tag; a build whose version cannot be
ordered, such as `dev`, counts as older). The reason: the `v4p` retention anchor a newer build writes
cannot be parsed by an older one, which then reads the chain as BROKEN (see "Mixed-version window" in
the audit anchor upgrade note). The refusal names the older replica(s), so the operator knows what to
stop:

```
an older replica is running: audit log purge refused: <replica id> (build v0.97.0, schema epoch 21, last seen 2027-01-02T10:00:00Z) older than this replica (build <version>, schema epoch 22); stop or upgrade it, then retry once it has been silent for 1m0s
```

A registry that cannot be read refuses the purge too (fail closed): the error says
`cannot read the replica registry`, it is a 500, and nothing is deleted.

Nothing changes on a single-node SQLite install, or when no older replica is running: the purge runs
as before. There is no setting; the 15 second and 60 second values are fixed.

**The limit: one upgrade boundary needs you to stop the old replicas yourself.** A replica built
before this release never writes to the registry, so it is invisible to it, and a purge on an
upgraded replica is not refused on its account. During the rolling upgrade that first brings this
release in, do not run an audit purge until every replica that still runs the previous release has
been stopped. From the next release on, every replica is in the registry and the refusal covers the
whole fleet. A stopped older replica that did register keeps refusing for at most 60 seconds after its
last heartbeat.

Rolling back past this release leaves the table in place (older binaries ignore it); it is harmless
and is not removed.
