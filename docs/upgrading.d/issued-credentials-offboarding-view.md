## Schema epoch 18: machine tokens record the user who issued them, and an offboarding view lists what a principal issued

**Who is affected.** Every install, at the schema level. Administrators who
offboard users or retire machine identities get a new read-only view.

**What changes.**

- The upgrade adds one nullable column, `issued_by_user_id`, to the machine-token
  table (`machine_identity_credentials`), and indexes it. It also adds an index on
  the lease table's existing `issued_by_user_id` column.
- The schema epoch moves to 18. The compatibility floor stays at 16, so a binary
  of the previous release still starts against an upgraded database. That binary
  ignores the new column, and the tokens it issues record no issuer.
- **There is no backfill.** Machine tokens issued before the upgrade have no
  recorded issuer, and neither do leases issued before schema epoch 17. The new
  view attributes such items to nobody and never lists them. They stay revocable
  through the existing routes.
- `GET /api/v1/users/{id}/issued-credentials` (optional `?project_id=`),
  `GET /api/v1/projects/{id}/members/{userId}/issued-credentials` and
  `GET /api/v1/projects/{id}/machine-identities/{machineId}/issued-credentials`
  list the live leases and the unrevoked, unexpired machine tokens a principal
  issued. Each item names the existing route that revokes it. An item is listed
  only if the caller could already see it through the existing routes.
- Suspending, deleting or removing a user from a project still revokes none of
  these items automatically.

**What to do.** Nothing at upgrade time. Add the view to your leaver process; see
[docs/operator/offboarding.md](../operator/offboarding.md). For items created
before the upgrade, use the per-config lease list, the per-machine token list and
the audit log, as described there.
