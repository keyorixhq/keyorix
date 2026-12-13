## Audit trail deployment binding: v3 formats (dormant)

This release teaches the server and `keyorix-server admin verify-audit` the deployment-bound (v3) forms of
the audit checkpoint signature, the high-water mark, the retention anchor, the verification state row
and the exported anchor (`deployment_id`), for #5291: two deployments that share key files (a copied
KEK, an archive restored on a second host) could authenticate each other's checkpoints and anchors.

The format is dormant until a later release mints a deployment id (DEPLOYBIND-2). Until then nothing
writes a v3 artifact, every existing checkpoint, anchor and state row verifies exactly as before, and
no operator action is needed. What changes now:

- `verify-audit` adds a not_proven line: the audit trail is not bound to a deployment, so the
  checkpoints and anchors of another deployment that shares these key files would authenticate.
- `verify-audit --deployment-id <id>` pins the expected deployment. Given for a trail that is not bound
  (every trail today), the verdict is BROKEN; do not pass it until your deployment has an id.
- Once an id is minted, a trail that carries the binding marker reads BROKEN for any checkpoint,
  high-water mark, state row or anchor of another deployment, or one from before the binding put back.
  Anchors exported before the binding (no `deployment_id`) are still cross-checked, with a warning.
