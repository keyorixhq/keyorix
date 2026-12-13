## `keyorix-k8s-sync`: agent and server must come from the same release

The agent used to find a secret's id by listing the whole environment page by page. It now asks
the server once, `GET /api/v1/secrets/by-name?name=...&project_id=...&environment_id=...`, then
reads the value as before ([ADR-133](../adr-133-k8s-sync-resolve-secret-by-name.md)). A sync pass
makes at most three requests per mapping, however many secrets the environment holds.

What you must do: upgrade the Keyorix **server first** (or in the same step), then the agent.
Agent and server must come from the same release; the chart `keyorix-k8s-sync` follows the
server release, so installing both from the same release satisfies this. Nothing changes in the
agent's configuration, token or permissions: the new request needs the same `secrets.read` scope
as the list it replaces.

How the agent reads a 404: it treats it as "the secret is gone" (and, with the default
`pruneOnRevoke: true`, drops the key from the target Secret, removing the Secret when no key is
left) only when the server says so with the reason `secret_not_found` in the 404 body. A 404
without that reason (a server that does not know the lookup route, a proxy, a wrong `keyorix_url`
path) is a plain error: the agent reports that the server did not recognise the request, counts
the target as failed, and removes and changes nothing. Against such a server the agent fails the
same way on every pass until the server is upgraded; the synced Secrets stay as they are. The
other side of this: on a server that does not send the reason, a secret that was really deleted
is not pruned either.

What you will see in the audit trail: one extra `secret.metadata_read` event ("looked up secret"
in the activity view) per mapping per sync pass, next to the `secret.read` event the value read
already writes. At the default 5 minute interval that is 288 extra events a day per mapping. They
are not value reads: they do not count towards `total_reads` or the read-frequency anomaly rules,
and they stay audited even with `insecure_audit_skip_reads` set.
