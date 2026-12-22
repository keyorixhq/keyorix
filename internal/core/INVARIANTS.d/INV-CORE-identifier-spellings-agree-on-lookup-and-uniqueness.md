- **INV-CORE-identifier-spellings-agree-on-lookup-and-uniqueness** For usernames, emails, project
  names and secret names, two spellings that uniqueness treats as one are found by the same
  lookup, and two spellings it treats as distinct are never answered with each other's object.
  The one open exception is the role-name lookup, which matches the raw name while role
  uniqueness folds case; it answers "not found", never another role, and is pinned so that
  fixing it forces the exception to be removed. Why: KCANON-1. Guard:
  `TestIdentCanonOracle_RealCore`, `TestIdentCanonOracle_RealCore_PlantedFoldLookupIsReported`
  (`internal/core`), `FuzzIdentCanon`. Not covered: groups, tags, token names, SCIM/SSO entry
  points, Postgres, the HTTP/gRPC decoders.
