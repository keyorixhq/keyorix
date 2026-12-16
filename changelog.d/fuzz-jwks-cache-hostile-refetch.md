### Added
- **New hostile-backend fuzz target `FuzzJWKSCacheHostileRefetch` for the OIDC JWKS second fetch.**
  The existing JWKS hostile target fetches once from a cold cache. The new one primes the
  resolver with a valid key set, ages the cache entry past its TTL (inside the stale grace) and
  applies the hostile program to the refetch only: a token signed by the cached key must keep
  verifying after any second response that is not a complete 200 set lacking that key and
  publishing another usable one. It does not assert the open hardening question in #5607, key
  rotation or address filtering.
