- **INV-CORE-scim-groups-ownership-gated** SCIM reaches only the groups SCIM created:
  `groups.scim_managed` is set true by `ProvisionSCIMGroup` and by no other request path
  (`UpdateGroupFields` writes name and description only; a backup restore writes the
  archive's value), and
  every group that predates the column (a schema epoch 14 upgrade, or a restore of an older
  archive) is native; ownership is never inferred from audit rows. `GetSCIMGroup`,
  `ReplaceSCIMGroup`, `PatchSCIMGroup` and `DeprovisionSCIMGroup` read the group through
  `getSCIMGroup`, which answers a native group with `storage.ErrGroupNotFound`, so every
  SCIM verb on it (get, rename, member add, remove or replace, delete) is the 404 a missing
  id gets, byte for byte, and changes nothing. `ListSCIMGroupsPage` pages
  `ListSCIMManagedGroupsPage`, and the `displayName eq` filter skips native groups, so a
  native group is neither listed nor counted. The delete check runs before
  `deleteGroupGuarded`'s transaction; that is sound only because the marker never changes
  at runtime (an operator flips it with the server stopped,
  `docs/upgrading.d/scim-manages-only-its-groups.md`). Why: #5370 (a SCIM token could rename
  or delete any group, native administrators' groups included) and #5363 (SCIM listed and
  read native groups). Guard: `server/http/handlers/scim_group_ownership_matrix_test.go`
  `TestSCIM_GroupOwnershipMatrix` (every group verb x native / SCIM-managed, answers
  compared with the missing-id answer, state compared before and after) and
  `TestSCIM_OwnershipMatrixCoversEveryHandler`;
  `internal/storage/store/local_groups_scim_managed_page_test.go`;
  `internal/storage/group_scim_managed_upgrade_test.go` (SQLite and Postgres) and
  `internal/backupfmt/loader_group_scim_managed_test.go` (upgrade and restore leave every
  group native). Not covered: a SCIM create or rename to a native group's name answers
  409, so the IdP learns that the name is taken; replicas below epoch 14 in a rolling
  upgrade still act on native groups.
