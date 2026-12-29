## Helm: the first start that binds the audit trail, with more than one replica

The first start of the release that binds the audit trail to this deployment (§6zzv) mints the
deployment id. How that start goes depends on how the server pods are replaced. What follows is what
the server does; the chart itself is unchanged.

**What the chart does today.** With `server.replicas: 1` the server Deployment uses
`strategy: Recreate`: the old pod stops before the new one starts. With `server.replicas` above 1 it
uses a `RollingUpdate` with `maxUnavailable: 1` and `maxSurge: 1`, and there is no value to change
that. A rolling update therefore runs new-release pods next to an old-release pod for a while, and can
start two new-release pods close together.

**Two new pods starting together.** This race is intended and safe. The pods take the audit
checkpoint lock in turn (a PostgreSQL advisory lock, shared by every replica), so exactly one pod
mints the id and writes one binding marker; the other finds the stored id and adopts it. Both end
bound to the same id and the trail verifies VALID. The pod that minted logs
`audit trail bound to deployment sha256:<fingerprint> (marker audit event #<N>)`; the other pod, and
every later start, logs `audit trail bound to deployment sha256:<fingerprint>` with the same
fingerprint. Which pod mints is not predictable.

**An old-release pod still running after the binding.** This is the case §6zzv warns about: the old
release cannot write the bound forms. Until it is replaced it refuses to write a checkpoint (`latest
checkpoint #N fails its signature under the current key version`) and its verification reads
`broken`. Once every pod runs the new release, run `keyorix audit verify --full` once.

**A deterministic first start.** To keep old-release pods from overlapping with the new ones, stop the
old pods before the new release starts:

- scale the server to zero, upgrade, then scale back up:
  `kubectl scale deployment <release>-keyorix-server --replicas=0`, then `helm upgrade ...`
  with your usual values (the chart scales back to `server.replicas`); or
- upgrade once with `--set server.replicas=1` (the chart then uses `Recreate`), wait for the pod to
  log `audit trail bound to deployment ...`, then upgrade again with your replica count. One pod
  mints the id, and the others adopt it when they start.

With the scale-to-zero route the new pods can still start together. That is the safe race described
above (one id, one marker), but which pod mints is not fixed. The single-replica route fixes it.

**When the binding is refused.** A start that cannot bind (for example when the stored audit
verification state cannot be trusted or continued, or the seal record cannot be trusted) logs `SECURITY: the audit trail was not bound to a deployment id; it keeps the
pre-binding artifact forms and binding is retried on the next start: <reason>`, and the server still
starts. A retention purge that runs during the mint makes it bind again over the new retention
anchor, up to three times, before it refuses this way. Fix the reason, then restart one pod.
