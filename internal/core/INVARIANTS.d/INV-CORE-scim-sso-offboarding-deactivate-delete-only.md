- **INV-CORE-scim-sso-offboarding-deactivate-delete-only** SCIM acts on an `sso:` account
  (external_id `sso:<provider>:<sub>`) only when that provider set
  `sso.providers[].scim_offboarding`, and then only to deactivate (`UpdateSCIMUser` with
  `active=false`, no email other than the stored one, and neither email nor displayName
  written) or to delete (`DeprovisionSCIMUser`). The decision is `scimMayOffboard` (scim.go),
  made on the pre-read and again on the locked row inside the transaction. Every other SCIM
  write (email, displayName, reactivation, group membership) still requires `scimOwned`, and
  the last-admin guard applies. Why: #3493 kept `sso:` accounts out of SCIM so a SCIM token
  could not rebind or take one over; JIT-OFFB-SCIM-ADOPT-1 allows only the revocation half.
  Guard: `scim_jit_pat_survives_idp_disable_test.go:TestJITOffboardingGap_PATSurvivesSCIMDeactivation`
  (key off refuses, key on revokes the PAT), `scim_sso_offboarding_test.go`
  (`TestSCIMOffboarding_KeyOnStillRefusesEveryOtherChange`, `_PUTDeactivationWritesNoAttribute`,
  `_OnlyTheOptedInProvider`, `_LastAdminGuardHolds`), and the two `sso-offboarding` rows of
  `TestLoginBlockingTransitions_RevokeEveryCredential`.
<!-- section: Account-state / exhaustiveness -->
