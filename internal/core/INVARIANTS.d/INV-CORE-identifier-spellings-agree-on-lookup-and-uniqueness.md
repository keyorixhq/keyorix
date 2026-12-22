- **INV-CORE-identifier-spellings-agree-on-lookup-and-uniqueness** For usernames, emails, project
  names and secret names, two spellings that uniqueness treats as one are found by the same
  lookup, and two spellings it treats as distinct are never answered with each other's object.
  Role names follow the same rule on the read path (`GET /api/v1/roles/by-name` folds, issue
  #5909); every path that turns a name into a grant, invitation, SSO mapping or admin check
  stays exact, so a name saying "Admin" never becomes the admin role. Why: KCANON-1. Guard:
  `TestIdentCanonOracle_RealCore`, `TestIdentCanonOracle_RealCore_PlantedFoldLookupIsReported`,
  `TestRoleNameRule_ReadFoldsGrantPathsAreExact`
  (`internal/core`), `FuzzIdentCanon`. Not covered: groups, tags, token names, SCIM/SSO entry
  points, Postgres, the HTTP/gRPC decoders.
