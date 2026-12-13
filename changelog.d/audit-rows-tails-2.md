### Fixed
- **`scim.group_updated` counts the members a SCIM PATCH or PUT really added and removed.**
  The row said `+N/-M members` from the ids the request named, so adding an existing
  member reported `+1` and removing a non-member reported `-1`; a PUT wrote a row whatever
  it changed. It now counts the inserts and deletes of the transaction, and a PATCH or
  PUT that changes nothing succeeds and writes no row, like the native group
  member rows. A SCIM group create that names one id twice records one member.
- **Removing a project member no longer records an environment-scoped role twice.**
  `RemoveProjectMember` listed the member's grants before its transaction, so a
  concurrent removal of the member's environment-scoped role on another replica was
  recorded by both calls. The per-role removal now takes the project's lock inside its
  transaction and waits for the member removal, so each grant gets one `role.removed` row.
