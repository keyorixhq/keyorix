## Kubernetes operator: a 403 no longer removes a synced Secret

Before, the operator read every HTTP 403 on a value read without a recognised code as "access
revoked" and, with the default `prunePolicy: Delete`, deleted the target Secret (reason
`UpstreamSecretGone`). A WAF, an ingress, a proxy or a network rule answering 403 could delete
a live Secret.

Now the only answer that removes a synced copy is an HTTP 404 whose body carries
`details.reason: "secret_not_found"` (the secret was deleted, or this token may no longer see
it). A 403 of any kind leaves the target Secret byte for byte as it is, whatever
`prunePolicy` says: `Ready=False` with the new reason `KeyorixAccessDenied` (the message says
nothing was removed and what to check), one Warning Event `KeyorixAccessDenied`, the counter
`keyorix_operator_access_denied_total`, and a retry with backoff. Schedule, max-reads,
suspended and expired answers are unchanged.

What you may need to do: if you relied on removing a workload's grant to clear the cluster
copy, delete the secret in Keyorix instead, suspend it with *Also clear copies synced to
Kubernetes clusters*, or delete the `KeyorixSecret`. An alert on `UpstreamSecretGone` no longer
fires for a 403; alert on reason `KeyorixAccessDenied` or on
`keyorix_operator_access_denied_total` to see a refused read. Nothing in the CRD or chart
values changes. See [the operator guide](../k8s-operator.md).
