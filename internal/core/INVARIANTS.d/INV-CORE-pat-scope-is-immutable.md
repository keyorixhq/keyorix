- **INV-CORE-pat-scope-is-immutable** A personal access token's restriction (`scopes`,
  `project_scope`, `environment_scope`, `allowed_cidrs`) is fixed when the token is created:
  no route under `/api/v1/auth/tokens` other than GET, POST and DELETE exists, no
  `internal/core/storage` method about a PAT starts with anything but Create, List, Get,
  Count, Revoke, BulkRevoke or Touch, and no core function that names `PersonalAccessToken`
  assigns one of the four fields, writes one of the four columns by name or calls a gorm row
  writer. To change a restriction the owner revokes the token and mints a new one, so the
  create-time checks (ceiling, expiry, audit) run again. Why: an edit path would let a stolen
  narrow token widen itself (ADR-042, row 042-C5).
  Guard: `internal/core/guards/pat_scope_immutable_guard_test.go` `TestPATScopeIsImmutable`
  (red proof over fixtures: `TestPATScopeGuard_RejectsAnUpdatePath`).
  **Not covered**: a raw SQL string naming the columns in a function that does not mention
  `PersonalAccessToken`; an upsert on an existing ID hidden behind `CreatePersonalAccessToken`
  inside `internal/storage/store`; the openapi spec.
