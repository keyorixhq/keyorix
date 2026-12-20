- **INV-HTTP-nul-input-refused-before-storage** A NUL character (U+0000) in the path,
  the query, or a JSON string of a request to an authenticated `/api/v1` route is
  answered 400 by the one `RejectNULInput` middleware, behind authentication (so a
  caller without credentials still gets 401/403) and before any handler or storage
  call; the answer is the same on SQLite (which would store it) and PostgreSQL (which
  rejects it, SQLSTATE 22021). The secret create, update and rotate routes skip the
  JSON-body check only (`secretValueBodyRoute`): their value is an encrypted payload.
  Why: a NUL reaching PostgreSQL answered 500 for a malformed request, invisible on
  SQLite. Guard: `generic_oracles_nul_test.go` (`TestGenericOracles_NULInputClass`,
  SQLite, every authenticated `/api/v1` route; `TestGenericOracles_NULInputClassRedGreen`
  plants a handler that accepts or fails on a NUL); `nul_input_pg_test.go`
  (`TestNULInput_PostgresRoutesAnswer400`, PostgreSQL); `server/middleware/reject_nul_test.go`.
  Not covered: headers, non-JSON bodies, gRPC string fields, routes outside `/api/v1`
  (probes, metrics, SCIM, public auth), other string fields on the three secret-value routes.
