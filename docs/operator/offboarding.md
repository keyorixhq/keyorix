# Offboarding a principal: the leases and machine tokens it issued

Suspending a user, deleting a user or removing a user from a project blocks that
user's own sign-in, sessions and personal access tokens. It does **not** revoke
what the user issued while they had access:

- **Dynamic-secret leases.** Each one is a database or cloud credential that stays
  valid on its target until it expires or someone revokes it.
- **Machine tokens.** A machine token authenticates as its machine identity, not as
  the person who issued it. Whoever holds the token keeps the machine's access.

The same applies to a machine identity that issued leases.

Keyorix does not revoke these automatically, because doing so could break a
running workload that a person started on purpose. Instead the administrator gets
a list, decides, and revokes each item through its existing revoke route.

## 1. List what the principal issued

| Situation | Route | Who may call it |
|---|---|---|
| A user was suspended or deleted | `GET /api/v1/users/{id}/issued-credentials` (add `?project_id=<id>` to narrow it to one project) | `users.read` (global) |
| A user was removed from a project | `GET /api/v1/projects/{id}/members/{userId}/issued-credentials` | `roles.assign` at that project, the same right that removes the member |
| A machine identity is being retired | `GET /api/v1/projects/{id}/machine-identities/{machineId}/issued-credentials` | `users.read` at that project |

The answer has two lists:

- `data.leases`: leases whose status is `active` or `revoke_failed`.
  `revoke_failed` means an earlier revoke did not reach the target, so the
  credential may still work there.
- `data.machine_tokens`: machine tokens that are neither revoked nor expired. This
  list is always empty for a machine identity, because tokens a machine issues for
  other machines are revoked together with it.

Each item carries `revoke_path`, the route that revokes it. No credential or token
value is ever returned.

The list shows only what the caller could already see through the existing routes:

- a lease needs `secrets.read` at its project and environment;
- a machine token needs `users.read` at its machine identity's project.

An administrator whose role covers only some projects therefore sees only those
projects' items. Check with a global administrator before concluding that nothing
is left.

A deleted user can still be looked up by id. Their leases and tokens are exactly
what this view is for.

## 2. Revoke what should not outlive the principal

Revoke each item through its existing route. Each route keeps its own permission
check and writes its usual audit event:

- **Lease:** `POST /api/v1/dynamic-secrets/leases/{leaseID}/revoke` (or
  `keyorix dynamic-secret revoke <lease-id>`). Needs `secrets.write` at the
  lease's scope. Writes audit event `dynamic_lease.revoked`, or
  `dynamic_lease.revoke_failed` if the target could not be reached; the lease then
  stays listed as `revoke_failed`.
- **Machine token:** `DELETE /api/v1/projects/{id}/machine-identities/{machineId}/tokens/{tokenId}`
  (or `keyorix machine token revoke <machine> <token-id>`). Needs `roles.assign`
  at the project. Writes audit event `machine_identity.token_revoked`.

To replace a machine token rather than just remove it, issue a new one for the
workload first, then revoke the old one.

Run the list again afterwards. A revoked item no longer appears.

## What the view cannot show

The view finds a lease or machine token only if the issuer was recorded when it
was created. That recording started at these schema epochs:

- schema epoch 17 for leases;
- schema epoch 18 for machine tokens.

Anything created earlier has no recorded issuer, is attributed to nobody and is
never listed. To find such items:

- **Leases:** list them per config with
  `GET /api/v1/dynamic-secrets/configs/{id}/leases`, then match them against the
  `dynamic_lease.issued` audit events of the person who left.
- **Machine tokens:** list them per machine identity with
  `GET .../machine-identities/{machineId}/tokens`, then match them against the
  `machine_identity.token_issued` audit events.

See also [upgrade note](../upgrading.d/issued-credentials-offboarding-view.md) and
[known-limitations.md](known-limitations.md#sign-in-and-sessions).
