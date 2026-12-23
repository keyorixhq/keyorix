## `keyorix-k8s-sync`: a 403 or an environment-list problem no longer removes a synced Secret

Before, the agent removed the synced key (and, with no key left, the whole target Secret,
with the default `pruneOnRevoke: true`) on any HTTP 403 and when the configured environment
was missing from the server's environment list. A proxy or ingress answering 403, a token
used from a network it is not allowed from, a misspelt environment name, an empty or
filtered list, or a login page served instead of the API could delete a live Secret. With
one target the mass-revocation breaker did not protect it.

Now the only answer that removes a synced copy is an HTTP 404 on the secret lookup or the
value read whose body carries `details.reason: "secret_not_found"` (the secret was deleted,
or this agent may no longer see it). A 403 of any kind, a 404 without that reason, and an
environment list that is a 404, lacks the environment or is not a well-formed list leave the
target Secret byte for byte as it is. The target is counted `failed`, retried with backoff,
and every pass logs `nothing was removed` and what to check.

What you may need to do: if you relied on removing an agent's grant to clear the cluster
copy, delete the secret in Keyorix instead, or remove the mapping (with `cleanup` on). Watch
the `failed` outcome (`keyorix_k8s_sync_secrets_total{outcome="failed"}`) to see a target
that is denied or misconfigured. Agent and server come from the same release; nothing in the
configuration changes. See [k8s-sync](../k8s-sync.md) and the 2026-12-21 amendment of
[ADR-133](../adr-133-k8s-sync-resolve-secret-by-name.md).
