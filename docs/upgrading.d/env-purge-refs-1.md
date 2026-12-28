## Environment purge removes the environment's grants, configs and leases; revoked leases lose their stored credential

**What changes.**

- **Environment delete.** Deleting an environment revokes the `active` dynamic-secret leases of
  its configs against their target databases right after the delete, and writes one
  `dynamic_secret.environment_cascade_revoke` audit event. A lease whose target drop fails stays
  `revoke_failed`, and the expired-lease sweep retries it. The configs are not disabled.
- **Environment purge.** When the retention run purges an environment that was deleted on its
  own, it now also deletes the role grants scoped to it (users, groups, machine identities, the
  legacy grants with no project included), its dynamic-secret configs, the leases of the
  environment or of those configs, and its rotation policies, in one transaction. Access-review
  items keep naming the environment. An environment is held back while any of its leases is
  `active` or `revoke_failed`, or while any secret or folder still names it; a later run takes it
  once they are gone. The retention run now purges secrets before environments.
- **Upgrade step.** At start the migration empties `credential_enc` and `credential_meta` of every
  lease whose status is `revoked`. Nothing reads them; earlier versions kept the issued password
  there, and backups and key sweeps carried it.

**What to do.** Nothing. The upgrade step is safe during a rolling upgrade: it touches only
revoked leases, which no version reads. A lease that a node still on the older version revokes
during the rollout keeps its credential until an upgraded node starts again. Restart one
upgraded node after the rollout to clear those too.

**Rows left by earlier environment purges.** Earlier versions deleted only the environment row,
so a server that has purged an environment still holds its grants, configs, leases and rotation
policies, and restore refuses its backups. Every environment purge now also deletes the rows that
name an environment id with no environment row, so the first retention run after the upgrade
cleans them. A lease that is still `active` or `revoke_failed`, and the config it names, are kept
until the expired-lease sweep revokes the lease; the next run takes both.

**Backups.** A backup taken after an environment purge now restores. A backup taken before the
upgrade, on a server that had already purged an environment, is still refused by restore's
dangling-reference check: take a new backup after the first retention run on the new version.
