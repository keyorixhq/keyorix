- **INV-HTTP-nul-input-refused-before-storage** A NUL character (U+0000) in the path,
  the query, or the body of a request to an authenticated `/api/v1` route is answered
  400 whatever the request's Content-Type (the handlers decode JSON without reading it)
  by the one `RejectNULInput` middleware, behind authentication (so a caller without
  credentials still gets 401/403) and before any handler or storage call; the answer is
  the same on SQLite (which would store it) and PostgreSQL (which rejects it, SQLSTATE
  22021). The secret create, update and rotate routes skip the body check only
  (`secretValueBodyRoute`): their value is an encrypted payload.
  Why: a NUL reaching PostgreSQL answered 500 for a malformed request, invisible on
  SQLite. Guard: `generic_oracles_nul_test.go` (`TestGenericOracles_NULInputClass`,
  SQLite, every authenticated `/api/v1` route, the JSON body sent with and without a
  Content-Type; `TestGenericOracles_NULInputClassRedGreen` plants a handler that accepts
  or fails on a NUL); `nul_input_pg_test.go` (`TestNULInput_PostgresRoutesAnswer400`,
  PostgreSQL, bodies with application/json, no type, text/plain and form type);
  `server/middleware/reject_nul_test.go`; `nul_input_test.go` (`TestSecretValueBodyRoute`).
  gRPC has its own screen (`INV-GRPC-nul-input-refused-before-handler`). Not covered:
  headers, routes outside `/api/v1` (probes, metrics,
  SCIM, public auth), other string fields on the three secret-value routes.
