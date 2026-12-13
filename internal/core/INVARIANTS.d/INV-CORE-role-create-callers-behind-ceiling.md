- **INV-CORE-role-create-callers-behind-ceiling** `CreateRoleWithScope` has no actor ceiling in
  core (it bundles the permission IDs it is given; `UpdateRole` has one), so the ceiling is the
  caller's: every non-test caller, and every five-argument `CreateRole` caller, calls
  `Authorize`/`AuthorizePrincipal` (directly or through a same-package helper) before it creates
  the role, lives under `server/http` or `server/grpc`, and `server/authzdiff/MATRIX.md`'s
  `CreateRoleWithScope` row names the matching REST and gRPC routes. A third caller without a
  ceiling, or outside those transports, fails the build instead of letting an actor mint a role
  with permissions it does not hold (authzdiff row X-C11).
  Guard: `internal/core/guards/role_create_ceiling_guard_test.go`
  `TestRoleCreateCallersSitBehindTheCeiling` (red proof over fixtures:
  `TestRoleCreateCeilingGuard_RejectsAThirdCaller`).
  **Not covered**: that the `Authorize` calls cover the permissions actually bundled (the authzdiff
  differential and the #169 tests own that); a helper reached through a function value or an
  interface; same-package functions are matched by name, not receiver.
