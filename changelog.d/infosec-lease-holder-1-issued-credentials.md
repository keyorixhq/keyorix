### Added

- **Offboarding view: the leases and machine tokens a principal issued.** `GET /api/v1/users/{id}/issued-credentials` (optional `?project_id=`), `GET /api/v1/projects/{id}/members/{userId}/issued-credentials` and `GET /api/v1/projects/{id}/machine-identities/{machineId}/issued-credentials` list the dynamic-secret leases that may still be live (`active` or `revoke_failed`) and the unrevoked, unexpired machine tokens a user or machine identity issued. Each item carries the existing route that revokes it. An item is listed only if the caller holds `secrets.read` at the lease's scope or `users.read` at the token's project. Suspend, delete and project-member removal still revoke nothing automatically. See `docs/operator/offboarding.md`.

### Security

- **A machine token now records the user who issued it (schema epoch 18).** The new column is nullable and is not backfilled. Tokens issued before the upgrade, and leases issued before schema epoch 17, have no recorded issuer and are not listed in the offboarding view.
