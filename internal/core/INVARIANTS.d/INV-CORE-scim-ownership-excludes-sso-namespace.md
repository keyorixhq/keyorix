- **INV-CORE-scim-ownership-excludes-sso-namespace** Every SCIM user operation and every
  SCIM group member ADD acts only on accounts SCIM provisioned: `scimOwned` (scim.go) is "a stored external id that is NOT in the `sso:`
  scheme", and every SCIM user operation (get, userName-filter list, page list, replace,
  patch, deprovision) and every SCIM group member add (create, replace, patch) goes through it
  (`scimOwned`, `scimManagedMember`, `IsSCIMManaged` for the handler). An `sso:` id is written
  by `resolveSSOUser` when a native account is claimed by verified email and by
  `provisionSSOUser` for JIT accounts; neither is SCIM's, and the row cannot tell them apart,
  so both are out of scope. The one exception is `sso.providers[].scim_offboarding`
  (`scimMayOffboard`, INV-CORE-scim-sso-offboarding-deactivate-delete-only): that provider's
  `sso:` accounts may be found by id or userName filter, deactivated and deleted, nothing else.
  The marker stays durable because `ProvisionSCIMUser` refuses an `sso:` externalId and an SSO
  link never rewrites a non-empty external id. A refused id answers exactly like a missing one
  (same status and body). Why: #3418 (a native administrator claimed through SSO became
  readable, editable, deactivatable and deletable by the SCIM token). Guard:
  `server/http/handlers/scim_ownership_matrix_test.go` `TestSCIM_OwnershipMatrix` (every SCIM
  operation x native / SSO-claimed native / SSO-claimed with its provider opted in /
  SSO-claimed with another provider opted in / SCIM-created / SCIM-created then SSO-linked)
  and `TestSCIM_OwnershipMatrixCoversEveryHandler` (fails on a `SCIMHandler` method with
  neither a matrix row nor a stated exemption); `scim_sso_claimed_test.go`
  (`TestSCIMEntryPoints_SSOClaimedAccountIsNotSCIMManaged`,
  `TestSCIMListAndFind_ExcludeSSOClaimedAccounts`);
  `scim_provision_reserved_externalid_test.go:TestProvisionSCIMUser_RejectsReservedSSOExternalID`;
  `scim_sso_link_keeps_scim_external_id_test.go:TestSCIM_SCIMCreatedThenSSOLinkedStaysManaged`.
  **Not covered** (SCIM group writes other than member adds, and group responses, are NOT
  ownership-gated): group member removal (PATCH remove, PUT with a member set that leaves an
  account out) and group rename apply to any member and any group, native included, with
  only the last-admin guard (SCIM-5); `DeleteGroup` deletes any group, native included, and
  its members lose the group's roles (matrix rows `groupPatchRemoveMember` and
  `groupReplaceDropsMember` pin the removals as allowed for every kind; `DeleteGroup` is
  exempted; open follow-up #5370). The group reads (`ListGroups`, `GetGroup`) render every
  member's id and email, native members included (`toSCIMGroup`; reads exempted in the
  matrix, open follow-up #5363). The PATCH response, and the PUT response (and a PATCH
  `replace members`, which goes through `ReplaceSCIMGroup`), render every member they
  leave, native members included: a PUT keeps an existing native member it names, because
  only adds are filtered (matrix rows `groupReplaceKeepsMemberRendersIt` and
  `groupPatchReplaceKeepsMemberRendersIt` pin this for every kind, #5363). POST responses
  carry only SCIM-managed members (a new group from filtered adds).
