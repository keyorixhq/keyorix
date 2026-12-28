### Security

- Deleting an environment now revokes the live dynamic-secret leases of its configs against their targets, as deleting a project does. Before, a credential issued before the delete stayed valid on the target database until its TTL ran out. The configs stay enabled, so a restored environment works again.
- On upgrade, leases that were revoked by an earlier version lose their stored credential (`credential_enc`, `credential_meta`). The step runs at every start and changes nothing once the rows are clean.

### Fixed

- Purging an environment deleted on its own now removes, in one transaction, every row that names it: user, group and machine-identity role grants scoped to it, its dynamic-secret configs and their leases, and its rotation policies. Before, only the environment row went, so `admin restore` refused a backup taken afterwards and a grant could come to life on a later environment given the same id. An environment with a lease that is still `active` or `revoke_failed`, or with any secret or folder left, is held back until they are gone. Access-review items keep naming it as review evidence. The same purge also removes the rows that earlier versions left behind for environments they had already purged (a lease that is still live, and its config, wait for the expired-lease sweep).
