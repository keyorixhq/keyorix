## Schema epoch 17: leases record their issuer, and agent identities get short leases

**Who is affected.** Every install, at the schema level; behaviour changes only for
machine identities of type `agent` (ADR-061 Amendment 1).

**What changes.**

- The upgrade adds two nullable columns to the dynamic-secret lease table:
  `issued_by_user_id` and `issued_by_machine_identity_id` (indexed). The schema
  epoch moves to 17 and the compatibility floor stays at 16, so a binary of the
  previous release still starts against an upgraded database (mixed versions
  mid-rollout, or a one-release rollback); it ignores the new columns, and the
  agent lease rules below do not apply on it. Leases that exist before the upgrade,
  or that an older binary issues, keep empty columns: they stay
  revocable through the existing revoke and revoke-all routes, but no identity
  can revoke them through the new revoke-own route.
- An `agent` identity issues a lease from a config with
  `POST /api/v1/dynamic-secrets/issue?ref=<project>/<environment>/<config>` when a
  role granted to it there lists `dynamic_secrets.lease` (the `project_agent`
  role does). An admin role, `secrets.write` or the bypass flag does not let an
  agent lease. Users and other machine identities may use the route with
  `dynamic_secrets.lease` or `secrets.write`, as on the existing issue route.
- A lease issued by an `agent` identity lasts 900 seconds unless it asks for
  less, and never more than 3600 seconds. An `agent` identity cannot renew a
  lease (403), and can revoke only the leases it issued, on every revoke route:
  an agent that also holds an admin role no longer revokes other identities'
  leases or runs revoke-all.
- `GET /api/v1/agent/access` shows an `agent` identity which secret references it
  may read and which dynamic configs it may lease from; any other caller gets 403.

**What to do.** Nothing for users, service, CI or `automation` identities. If an
`agent` identity was used to renew leases or to revoke other identities' leases,
use a non-agent identity for that.
