## The first start binds the audit trail to this deployment (ADR-127, #5291)

On the first server start after the upgrade, the server binds the audit trail to a new random
deployment id, once, in one transaction:

- it stores the `audit_deployment_id` row;
- it appends one audit event, `system.audit_deployment_bound`;
- with `storage.encryption` enabled, it writes a fresh checkpoint and high-water mark, re-signs the
  retention anchor and re-saves the verification state, all signed under the id.

The log says `audit trail bound to deployment sha256:<12 hex> (marker audit event #N)`. Every later
start and every other replica loads the stored id (`audit trail bound to deployment ...`). Nothing
needs configuring. After the binding, two deployments that share the key files no longer
authenticate each other's checkpoints and anchors, and `admin audit restart-chain` can plan a
restart (before this release it refused every server-written trail as "not bound to a deployment id").

If the trail does not verify at that start (a broken chain, a tampered high-water mark, an untrusted
seal record), the server logs `SECURITY: the audit trail was not bound to a deployment id ...`,
starts unbound, and tries again on every later start. Fix the cause first (see
`docs/operator/audit-chain-break-runbook.md`). Binding would re-sign the tampered artifacts, so it
is never done over a break.

**Upgrade every replica together.** Stop all replicas, then start the new ones. A replica of an
earlier release that runs after the binding signs and reads in the pre-binding form:

- it refuses to checkpoint ("latest checkpoint #N fails its signature under the current key
  version");
- it reads the online status `broken`;
- its verification state row makes `admin verify-audit` read BROKEN ("an artifact from before the
  binding was put back (downgrade)").

The same applies to a rollback to an earlier release after the first start. To recover, run the new
release on every replica, then run one full verification (`keyorix audit verify --full`, or
`GET /api/v1/audit/verify?full=true`). It reads `valid`, and checkpoints resume.
