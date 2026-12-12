## `keyorix-k8s-sync` needs a server that answers `GET /api/v1/secrets/by-name` (v0.87.2 or later)

The agent used to find a secret's id by listing the whole environment page by page. It now asks
the server once, `GET /api/v1/secrets/by-name?name=...&project_id=...&environment_id=...`, then
reads the value as before ([ADR-133](../adr-133-k8s-sync-resolve-secret-by-name.md)). A sync pass
makes at most three requests per mapping, however many secrets the environment holds.

What you must do: upgrade the Keyorix **server first** (or in the same step) to v0.87.2 or later,
then the agent. The chart `keyorix-k8s-sync` follows the server release, so installing both from
the same release satisfies this. Nothing changes in the agent's configuration, token or
permissions: the new request needs the same `secrets.read` scope as the list it replaces.

What happens if the agent is newer than the server: a server without the route answers 404 to
every lookup, and the agent reads a 404 as "the secret is gone". With the default
`pruneOnRevoke: true` that drops the key from the target Secret, and removes the target Secret
when all of its keys are affected (see "Fetch failures" in [k8s-sync](../k8s-sync.md)). The
mass-revocation breaker stops the pruning when more than one target is affected and they are
more than 20% of all targets; an install with a single target is not covered by it. Upgrade the
server before the agent, and keep `pruneOnRevoke` as it is.

What you will see in the audit trail: one extra `secret.metadata_read` event ("looked up secret"
in the activity view) per mapping per sync pass, next to the `secret.read` event the value read
already writes. At the default 5 minute interval that is 288 extra events a day per mapping. They
are not value reads: they do not count towards `total_reads` or the read-frequency anomaly rules,
and they stay audited even with `insecure_audit_skip_reads` set.
