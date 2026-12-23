- **INV-HTTP-scim-user-write-needs-token-and-named-row** A SCIM Users write (POST, PUT, PATCH,
  DELETE under `/scim/v2/Users`) changes stored state only when the Authorization header is the
  configured token (bare or as `Bearer <token>`), and then changes at most the SCIM-managed
  account its path id names (a run of ASCII digits; leading zeros read as the same id). A native
  account (empty external id) never changes, and an SSO-claimed account (`sso:` scheme) never
  changes while no provider sets `scim_offboarding` (this fixture configures none; with it on,
  deactivate/delete only, see INV-CORE-scim-sso-offboarding-deactivate-delete-only, not covered
  here); neither account's personal access tokens are revoked. A PATCH or
  PUT deactivates only on an effective `active=false`; any unparseable `active` answers 400 with
  nothing applied; a GET writes nothing; an unauthenticated answer carries no account data.
  Why: SCIM is a static bearer token with no session behind it, so the row check is the only
  authorisation (#120, #3418). Guard: `FuzzSCIMUserWriteStateChange` (`scim_state_change_fuzz_test.go`,
  `scripts/fuzzing/targets.d/server-http-handlers__FuzzSCIMUserWriteStateChange.conf`), with
  `TestSCIMStateChange_Control` (liveness), `TestSCIMStateChange_OracleSelftest` and
  `TestSCIMStateChange_RedProof` (three router defects, each caught). Not covered: SCIM Groups;
  SSO offboarding (`scim_offboarding` on); the real route table (the fixture repeats the Users
  routes); the 429 throttle under a shared client IP; PATCH operations other than replace/add.
  A SCIM Users/Groups write body with bytes after its JSON value is refused 400 invalidSyntax and
  applies nothing (`TestSCIMWrites_TrailingDataRefused`, #5638; the fuzz oracle S4 judges it too).
