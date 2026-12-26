- **INV-CORE-issuer-offboarding-view** `ListIssuedCredentials` (the offboarding view of
  FABLE-INFOSEC-AUTHZ-1 D-B (a), REDTEAM D-4) is read-only and never widens access. It lists
  the leases whose issuer columns name the principal and whose status is `active` or
  `revoke_failed`. For a user issuer it also lists the unrevoked, unexpired machine tokens
  whose `issued_by_user_id` names the user. It names exactly one principal (`ErrValidation`
  otherwise). A lease is listed only if the caller holds `secrets.read` at the lease's
  (project, environment), and a token only if the caller holds `users.read` at its machine
  identity's project. A failed permission lookup refuses the whole view rather than
  returning a short list. A machine issuer is resolved inside the route's project (404
  outside it). The view returns no credential or token value. It revokes nothing:
  suspend, delete and project-member removal never revoke automatically, and revocation
  goes only through the existing revoke routes with their own checks and audit events.
  `IssueMachineToken` records the issuing user (`IssuedByUserID`) whenever the issuer is
  a user, not a credential. Rows written before the issuer columns existed have no issuer
  and are never listed. Why: an administrator must be able to see and revoke what a
  leaver issued, without the view becoming a cross-scope read.
  Guard: `internal/core` `TestIssuedCredentials_SQLite` / `TestIssuedCredentials_Postgres`
  (`UserLeaseListedAfterSuspend_OtherPrincipalNot_RevokeWorks`, `UserLeaseListedAfterDelete`,
  `MemberRemoval_ProjectFilter`, `MachineTokenIssuedByUserListed_OthersNot_RevokeWorks`,
  `MachineIssuerLeaseListedOnByIDRoute`, `CallerWithoutReadSeesNothing`,
  `PermissionLookupFaultFailsClosed`, `ExactlyOnePrincipal`); `internal/storage`
  `TestMachineCredentialIssuerUser_UpgradeKeepsExistingTokens` (and `_Postgres`).
