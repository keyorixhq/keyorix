- **INV-CORE-issued-credentials-never-cut-list** The offboarding view
  (`ListIssuedCredentials`, `issued_credentials.go`) never returns a list that was cut at a
  row cap. Storage fetches a principal's live leases and machine tokens newest first, before
  the caller's permission filter, and returns one row more than its cap (10000) when the
  principal has more; core refuses that with `ErrIssuedCredentialsOverCap` (HTTP 422
  `IssuedCredentialsOverCap`) instead of filtering the cut list. Exactly the cap is a full
  list and is shown. Why: a cut list filtered by permission can hide the very leases the
  reviewer needs to revoke while looking complete (#6187). Guard:
  `TestListIssuedCredentials_RefusesOverTheStorageCap` (core, through real storage so the two
  caps cannot drift), `TestListLiveLeasesIssuedBy_ReturnsOneRowPastTheCap`,
  `TestListLiveMachineCredentialsIssuedByUser_ReturnsOneRowPastTheCap` (storage),
  `TestListUserIssuedCredentials_OverTheCapIs422` (handlers).
