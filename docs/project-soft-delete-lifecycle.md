# Project soft-delete and restore: what happens to each child

`DELETE /api/v1/projects/{id}` (gRPC `ProjectService.DeleteProject`)
soft-deletes a project. `POST /api/v1/projects/{id}/restore` brings it back until the retention
window ends. After that, the purge job (`PurgeDeletedProjectsBefore`) hard-deletes the project
and its children. The table below lists, for every kind of row that belongs to a project, what
each of the three steps does to it.

The delete is one transaction (`core.DeleteProject`: `deleteProjectCascade`, then the
machine-identity step). The restore is also one transaction (`core.RestoreProject`: the
machine-identity step, then `LocalStorage.RestoreProject`). The only work done after commit is
revoking dynamic-secret leases against their external targets.

| Child | On soft-delete | On restore | On purge | Guard |
|-------|----------------|------------|----------|-------|
| Project row | `deleted_at` set (row-locked first, INV-STORE-21) | `deleted_at` cleared | hard-deleted | `concurrency_restore_project_vs_delete_postgres_test.go` |
| Secrets (and folders) | soft-deleted with the project's `deleted_at`; purge date frozen | only those with that `deleted_at` come back; secrets deleted earlier stay in the recycle bin | hard-deleted with versions, dependencies, ACLs | `restore_test.go`, `local_secrets_cascade_sweep_test.go` |
| Environments | soft-deleted with the same `deleted_at` | the same matching rule | hard-deleted | `restore_test.go` |
| Shares (`share_records`) | revoked | **not** restored ("delete means gone", #370) | removed | `local_sharing_test.go` |
| Secret ACL grants | deleted (#2798) | **not** restored | n/a | `local_lifecycle_cascade_test.go` |
| Access requests (and their approvals) | approved secret-scoped requests moved to `expired` (#2797) | **not** re-opened | every request of the project, in any state, hard-deleted with its approvals (`ProjectPurgeCascades`, `ProjectPurgeIndirectCascades`); the decisions stay in audit events | `local_lifecycle_cascade_test.go`, `TestPurgeDeletedProjectsBefore_ProjectReferences` |
| User and group role grants at the project | kept, they stop applying while the project is deleted | apply again, but only if the restoring admin could grant every admin-tier role among them (#161) | hard-deleted | `restore_admin_ceiling_test.go` |
| Machine-identity role grants at the project | kept, they stop applying | apply again | hard-deleted (#2795) | `TestPurgeDeletedProjectsBefore_RemovesMachineIdentityRoles` |
| **Machine identities** (#3433) | an **active** identity whose only live roles are in this project (home project or a role there; no role at global scope or in another live project) is **suspended**. Its tokens and OIDC logins stop on every replica: the auth cache re-reads the identity state on each hit. One `machine_identity.suspended` audit event per identity, actor = the deleting admin, reason "project soft-delete". Identities with a live role elsewhere keep working. | exactly the identities this delete suspended come back to `active`, and only those nothing has written since; one `machine_identity.activated` event each, reason "project restore". An identity an admin suspended, or acted on during the deletion window, stays as the admin left it. | the identities are not purged; they stay suspended. The suspension marker (`cascade_suspended_project_id`, `cascade_suspended_at`) is cleared (`ProjectPurgeNullifies`); `project_id` keeps naming the purged project as history | `project_delete_machine_suspend_test.go`, `dead_credentials_walk_test.go` (`machine_token_project_deleted`), `TestPurgeDeletedProjectsBefore_ProjectReferences` |
| Dynamic-secret configs | disabled; active leases revoked against their targets after commit (#369) | **not** re-enabled: an admin re-enables each config explicitly | hard-deleted with their leases (`purgeProjectChildren`). The whole project purge is held back while any lease of the project or of its configs is `active` or `revoke_failed`; the first run after the last such lease finishes takes the project | `TestDeleteProject_RealStorage_DisablesDynamicSecretConfigsAndRevokesLeases`, `TestPurgeDeletedProjectsBefore_RemovesProjectChildren`, `TestPurgeDeletedProjectsBefore_HoldsProjectWithLiveLease` |
| Notifications, rotation policies, secret dependencies, project-scoped group memberships (`user_groups`) | unchanged | unchanged | hard-deleted (`ProjectPurgeCascades`) | `TestPurgeDeletedProjectsBefore_ProjectReferences` |
| Project invitations (with their accept tokens) and project memberships | unchanged | unchanged | hard-deleted (`purgeProjectChildren`) | `TestPurgeDeletedProjectsBefore_RemovesProjectChildren` |
| Pending global invitations that assign a role in the project | unchanged | unchanged | the project is removed from their assignments in the same transaction; one left with no grant is revoked | `TestPurgeDeletedProjectsBefore_DropsPurgedProjectFromPendingGlobalInvitations` |
| Access-review campaigns and their items | unchanged | unchanged | kept as review evidence: `access_review_campaigns.project_id` and the items' `environment_id` and `secret_id` are historical references. `DeleteClosedAccessReviewsBefore` removes a closed campaign and its items on the campaign's own retention window | `TestProjectPurge_LeavesNoDanglingReference`, `TestAdminBackupRestore_AfterProjectPurgeWithReviewCampaign` |
| Audit events, break-glass activations | unchanged | unchanged | kept (historical references); audit retention and `DeleteExpiredBreakGlassBefore` own their lifetime | `TestPurgeDeletedProjectsBefore_ProjectReferences` |
| Connector project bindings | unchanged | unchanged | kept (historical reference); a connector pinned to a project that no longer exists fails closed at boot (`server/wire_connect.go`) | `TestPurgeDeletedProjectsBefore_ProjectReferences` |
| Personal access tokens scoped to the project or one of its environments | not changed by the delete | not changed | the token row stays and keeps naming the purged ids; a restore keeps those ids vacant | `TestRaiseHistoricalIDFloors_EveryParent` |

## An environment deleted on its own (project kept)

`DELETE /api/v1/environments/{id}` soft-deletes one environment; the delete is refused
while it holds an active secret. `POST /api/v1/projects/{projectId}/environments/{id}/restore`
(`core.RestoreEnvironment`) brings it back until the
retention window ends, and then `PurgeDeletedEnvironmentsBefore` hard-deletes it in one
transaction with every row that names it (ENV-PURGE-REFS-1). The rule for each table is in
`internal/storage/store/local_purge_environment_refs.go`, and
`TestEnvironmentReferencesAreClassified` fails on any column that references an environment
and has no rule.

| Child | On soft-delete | On restore | On purge | Guard |
|-------|----------------|------------|----------|-------|
| Environment row | `deleted_at` set | `deleted_at` cleared | hard-deleted, unless held back (rows below) | `TestPurgeDeletedEnvironmentsBefore_EnvironmentReferences` |
| User, group and machine-identity role grants scoped to the environment (also the legacy shape with no project) | kept; they stop applying while the environment is deleted | apply again (the restoring admin must be able to grant every admin-tier role of the project, #161) | hard-deleted, so no grant comes to life on a later environment given the same id | `TestPurgeDeletedEnvironmentsBefore_EnvironmentReferences`, `TestAdminBackupRestore_AfterEnvironmentPurge` |
| Dynamic-secret configs | stay enabled; issue and renew are refused in the deleted environment; active leases are revoked against their targets after commit | work again | hard-deleted | `TestDeleteEnvironment_RevokesItsDynamicSecretLeases`, `TestPurgeDeletedEnvironmentsBefore_EnvironmentReferences` |
| Dynamic-secret leases (of the environment or of its configs) | `active` ones revoked after commit; one whose target drop fails stays `revoke_failed` for the sweep | stay revoked | hard-deleted. While any of them is `active` or `revoke_failed` the environment is **held back**; the first run after the last one finishes takes it | `TestPurgeDeletedEnvironmentsBefore_HeldBack` |
| Rotation policies scoped to the environment | unchanged | unchanged | hard-deleted | `TestPurgeDeletedEnvironmentsBefore_EnvironmentReferences` |
| Secrets and folders of the environment | (the delete is refused while an active secret exists; folders and secrets already in the recycle bin stay) | unchanged | the environment is **held back** while any secret node names it; the secret purge runs first in the same retention run, so it is taken once its last secret is purged | `TestPurgeDeletedEnvironmentsBefore_HeldBack`, `TestEnvironmentPurge_LeavesNoDanglingReference` |
| Access-review items naming the environment | unchanged | unchanged | kept as review evidence (historical reference); the campaign's own retention removes them | `TestEnvironmentReferencesAreClassified` |
| Access requests | unchanged | unchanged | not touched by an environment purge: requests are removed with their project, and the decisions stay in the audit log | `TestPurgeDeletedProjectsBefore_ProjectReferences` |

Every environment purge also deletes the rows above that name an environment id with no
environment row: earlier versions deleted only the environment row. A lease that is still
`active` or `revoke_failed`, and the config it names, wait for the expired-lease sweep
(`TestPurgeDeletedEnvironmentsBefore_SweepsOrphansOfEarlierPurges`).

A backup taken after an environment purge restores on SQLite and PostgreSQL
(`TestAdminBackupRestore_AfterEnvironmentPurge`). Nothing names the purged id any more, so a
restored host may give it to the next environment it creates; no grant, config, lease or
rotation policy comes with it.

A backup taken after a project purge restores: every row the purge keeps is classified historical,
and restore's mandatory dangling-reference check skips exactly those columns. The restore raises the
`projects`, `environments` (and other parents') id counters past every id such a row or a token
scope still names, so a project or environment created after the restore never takes a purged id.

Invariants: `internal/storage/store/INVARIANTS.d/INV-STORE-project-child-liveness.md` (no child
becomes live under a deleted project),
`INV-STORE-project-delete-suspends-machine-identities.md`,
`INV-STORE-project-purge-leaves-no-orphans.md` (the purge leaves no reference to the project or
to its purged environments except a classified historical record) and
`server/admin/INVARIANTS.d/INV-ADMIN-restore-never-reissues-purged-id.md`.
