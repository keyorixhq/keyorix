- **INV-CORE-role-name-lookup-exact-for-grants-folded-for-read** `storage.GetRoleByName` matches the stored
  role name exactly and never folds case; it is what every grant, invitation, SSO role mapping, break-glass
  role and the admin check (`roleSetContainsAdmin`) resolve a typed or configured name with. Only the
  read-only `storage.GetRoleByNameFolded` (exact first, then `name_folded`) folds, and only
  `GET /api/v1/roles/by-name` calls it; a caller that acts on its answer uses the returned id or stored name.
  Why: #5909 (role names are unique ignoring case, so the read route must find them by any spelling); a
  folding grant path would turn a mapping or grant saying "Admin" into the admin role.
  Guard: `TestRoleNameRule_ReadFoldsGrantPathsAreExact` (`internal/core`),
  `TestGetRoleByNameFolded_ExactStaysExactFoldedIsReadOnly` (`internal/storage/store`),
  `TestRBACHandler_GetRoleByName_FoldsAndShowsStoredSpelling_5909` (`server/http/handlers`),
  `TestIdentCanonOracle_RealCore` (`internal/core`).
  **Not covered**: a new caller that resolves a grant from `GetRoleByNameFolded` is not detected by a static guard.
