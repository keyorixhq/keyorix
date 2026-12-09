### Fixed

- A storage fault while the grant ceiling reads the actor's authority, or while a role-set replacement (`PUT /api/v1/users/{id}/roles`, `PUT /api/v1/projects/{id}/members/{userId}`) reads the roles it replaces, is now the retryable 503 `storage_unavailable` with `Retry-After` before anything commits, instead of an unclassified 500 (the core error also carried the driver text, which the handlers then had to hide). A refusal is still a 403 and nothing changes (#3938 pre-commit-1 tail).

### Testing

- `TestReplaceUserRoleSet_ReadFaultBeforeCommit1_IsStorageUnavailable` and `TestSetProjectMemberRole_ReadFaultBeforeCommit1_IsStorageUnavailable` inject the fault on each read on SQLite and Postgres; `TestUpdateUserRolesHTTP_CeilingReadFault_Is503` and `TestUpdateProjectMemberHTTP_ReadFaultBeforeCommit1_Is503` drive both REST routes through a real router.
