### Testing

- FuzzCredentialLookupRaw_MatchesGORM now compares every returned field and seeds a non-active identity, case and wildcard hashes; eleven oracle-health plants cover FuzzGormListSQLShape (interpolated search, type, request-id, ip, actions; dropped tenant predicate) and the raw credential lookup (LIKE, case fold, constant state, constant revoked, swapped name).
