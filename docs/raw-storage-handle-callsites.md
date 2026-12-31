# Raw storage handle call sites: `(*core.KeyorixCore).Storage()`

Audit for issue #6184 (AUTHZ-RAW-STORAGE-AUDIT-1). `(*KeyorixCore).Storage()`
(`internal/core/service.go`) returns the raw `storage.Storage` handle. A read or write
through it skips every authorization the core applies, so each production use must
either run outside any request (INFRA) or run on a request path after an authorizer
that has already refused a caller without the permission (REQUEST-PATH).

This table is kept true by `TestRawStorageHandleUsesAreAllowlisted`
(`server/http/raw_storage_handle_allowlist_guard_test.go`): it fails when a production
file outside the allowlist uses the method, when an allowlisted file's uses change
(each use is recorded as the storage method called on the handle, or for a handle that
is passed on, type-asserted or kept, the callee or shape; so swapping one read for
another at the same count fails), and when an entry names a file that no longer uses it. The allowlist is one
file per entry, `server/http/raw_storage_handle_allow_entry_<slug>_test.go`, each with
its class and reason. **A new use needs a row here and an entry there.**

## 1. Count

Counted with `go/types`, not text search: a use is any selector whose object is the
method `Storage` of the named type `internal/core.KeyorixCore`, so calls, method values
and calls through renamed imports or local variables all count, and other types'
`Storage()` methods and comments do not. Scope: non-test files of the root module.

| | Count |
|---|---|
| Uses | **60** |
| Files | **42** |
| Of which `internal/` | 1 (`internal/encryptionops`) |
| Of which `server/` (excluding `server/middleware`) | 52 (gRPC 10, HTTP handlers 15, scheduler/boot/shutdown 27) |
| Of which `server/middleware` | 7 |
| Interface types declaring a `Storage()` method that a `*KeyorixCore` is called through | 0 |

The 59/41 total in the issue was right when it was written (it is 60/42 now, with the
CSRF key ring wiring in `server/http/csrf_wiring.go`); its breakdown was not. `internal/core/authz.go:254`
is a comment, not a call (a grep false positive), and `server/` holds 26
scheduler/boot/shutdown uses, not "21+". A plain `rg '\.Storage\(\)'` over non-test
files finds 63 matches because it also counts that comment, other types' `Storage()`
methods and a comment in `scripts/analysis`.

## 2. Classification

Authorizer = the check that refuses before the raw read runs (route gate from
`server/http/router.go`, or the gRPC/handler check). Test = the test that proves a
caller without the permission, or with the permission in another project, is refused.
The HTTP routes are all covered by `TestRawStorageHandleRoutesRefuseOtherProjectCallers`
(`server/http/raw_storage_handle_refusal_test.go`, new in this PR): a project_admin of
another project and the admin's PAT confined to another project get a 403 with no canary
data, and write routes leave their target unchanged. Callers with no grant at all are
covered by the existing walks `TestEveryGETRouteWithholdsDataFromZeroGrantCredentials`
and `TestEveryWriteRouteRefusesAndChangesNothing_*` (`server/http`), and on gRPC by
`TestEveryGRPCMethodRejectsLowPrivilegeCaller` (`server/grpc`), which also uses a viewer
and a restricted PAT in a decoy project.

**Result: every REQUEST-PATH use sits behind an authorizer, and each has a refusal test.
No gap was found, so no fix and no security-closures row.**

### INFRA (28): no request caller

| Site | Class | Authorizer | Test |
|---|---|---|---|
| `server/http/csrf_wiring.go:16` (`newCSRFProtection`, handle kept as `middleware.CSRFKeyStore`) | INFRA | n/a: boot-time wiring; the store reaches only the CSRF key ring row in `system_metadata` | `TestRawStorageHandleUsesAreAllowlisted`; the key ring's own tests in `server/middleware` |
| `internal/encryptionops/audit_transition.go:64` (`auditKeyChange.close`, `io.Closer` close) | INFRA | n/a: CLI key change, closes the DB it opened | n/a |
| `server/scheduler_anomaly_detection.go:24` (`NewAnomalyDetector`) | INFRA | n/a: background job | n/a |
| `server/scheduler_anomaly_detection.go:68` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_audit_checkpoint.go:51` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_audit_owed_backfill.go:28` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_auto_rotation.go:27` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_break_glass_review_reminder.go:33` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_certificate_expiry.go:27` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_compliance_digest.go:27` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_data_retention.go:42` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_dynamic_secret_sweep.go:29` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_evidence_delivery.go:33` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_expiry_reminder.go:27` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_jit_access_expiry.go:34` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_license_expiry.go:28` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_login_attempt_prune.go:26` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_mfa_stepup_grant_prune.go:42` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_read_quota_alerts.go:26` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_recertification.go:31` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_recover_admin_alert.go:30` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_retention_purge.go:30` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/scheduler_rotation_reminder.go:27` (`lockedRun`) | INFRA | n/a: background job | n/a |
| `server/schema_floor_watch.go:64` (DB handle) | INFRA | n/a: boot/background watcher | n/a |
| `server/schema_floor_watch.go:66` (log of the storage type) | INFRA | n/a: boot/background watcher | n/a |
| `server/shutdown.go:113` (`closeStorageOnShutdown`) | INFRA | n/a: process exit | n/a |
| `server/wire_connect.go:330` (`resolveConnectorOwnership`) | INFRA | n/a: boot-time wiring | n/a |
| `server/wire_connect.go:365` (`warnConnectConfigDrift`) | INFRA | n/a: boot-time wiring | n/a |

`lockedRun` (`server/scheduler_run.go`) uses the handle only for `WithSchedulerLock`.

### REQUEST-PATH, gRPC (10)

| Site | Class | Authorizer | Test |
|---|---|---|---|
| `server/grpc/services/audit_service.go:159` (`reauthorizeAuditStream`, account state) | REQUEST-PATH | `authorizeGlobal(audit.read)`, `audit_service.go:535`; this read is the mid-stream re-check itself | `TestReauthorizeAuditStream_PermissionDeniedNoGrant` (`coverage_s18_test.go`) |
| `server/grpc/services/audit_service.go:165` (same) | REQUEST-PATH | same | same |
| `server/grpc/services/audit_service.go:590` (`StreamAuditLogs` drain) | REQUEST-PATH | `authorizeGlobal(audit.read)`, `audit_service.go:535` | `TestAuditService_StreamAuditLogs_PermissionDenied` (`audit_stream_test.go`), `TestEveryGRPCMethodRejectsLowPrivilegeCaller` |
| `server/grpc/services/audit_service.go:663` (`latestAuditID`) | REQUEST-PATH | same | same |
| `server/grpc/services/role_service.go:337` (`resolvePermissionIDs`) | REQUEST-PATH | `authorizeGlobalMutation(roles.read, roles.write)` in `CreateRole` (`role_service.go:57`, call at `:69`) and `UpdateRole` (`:116`, call at `:149`), plus a per-permission `core.Authorize` | `TestRoleService_CreateRole_PermissionDenied`, `TestRoleService_CreateRole_RolesWriteHolderCannotBundleSystemWrite` (`role_service_test.go`) |
| `server/grpc/services/secret_service.go:704` (scope resolution in `authorizeSecretScoped`) | REQUEST-PATH | the authorizer's own input: `AuthorizeSecretPrincipalForSecret` runs on the row it reads | `TestSecretService_PerSecretOps_ScopedToOtherProjectDenied` (`secret_service_test.go`), `TestEveryGRPCMethodRejectsLowPrivilegeCaller` |
| `server/grpc/services/share_service.go:159` (`shareProjectIDs`, MFA projects) | REQUEST-PATH | `authorizeGlobal(secrets.read)`, `share_service.go:110`; the read can only add an MFA refusal | `TestShareService_ListUserShares_DeniesGlobalScopeMFABypass` |
| `server/grpc/services/share_service.go:274` (scope resolution in `authorizeShareScoped`) | REQUEST-PATH | the authorizer's own input: `AuthorizePrincipal` on the resolved project | `TestShareService_ShareSecret_ScopedToOtherProjectDenied`, `TestShareService_AuthorizeShareScoped_RealMissingIsNotFound` |
| `server/grpc/services/share_service.go:278` (same) | REQUEST-PATH | same | same |
| `server/grpc/services/system_service.go:177` (`dbLatencyMs`, HealthCheck) | REQUEST-PATH | `authorizeGlobal(system.read)`, `system_service.go:96`; returns a latency only | `TestGetMetrics_PermissionDenied_S21b` (`coverage_s21b_test.go`) |

### REQUEST-PATH, HTTP handlers (15)

| Site | Class | Authorizer | Test |
|---|---|---|---|
| `server/http/handlers/access_review_campaign_export_csv.go:51` (decider names) | REQUEST-PATH | `RequireScopedPermission(roles.read, projectScope)`, `router.go:537`; the campaign itself is loaded scoped to the route's project | `TestRawStorageHandleRoutesRefuseOtherProjectCallers` |
| `server/http/handlers/audit.go:324` (`ExportAuditLogs`) | REQUEST-PATH | `RequirePermission(system.read)` (global), `router.go:1168`, inside the `audit.read` group (`:1156`) | `TestAuditExportRequiresSystemRead`, `TestRawStorageHandleRoutesRefuseOtherProjectCallers` |
| `server/http/handlers/audit_export_csv.go:50` | REQUEST-PATH | `RequirePermission(system.read)`, `router.go:1169` | same |
| `server/http/handlers/audit_anomaly.go:34` (`ListAnomalyAlerts`) | REQUEST-PATH | `RequirePermission(system.read)`, `router.go:1185` | `TestListAnomalyAlertsRequiresSystemRead`, `TestRawStorageHandleRoutesRefuseOtherProjectCallers` |
| `server/http/handlers/catalog.go:476` (`CreateProjectEnvironment`, project exists) | REQUEST-PATH | `RequireScopedPermission(secrets.write, projectScope)`, `router.go:690` | `TestRawStorageHandleRoutesRefuseOtherProjectCallers` (asserts no environment created) |
| `server/http/handlers/crypto_inventory.go:185` (`cryptoInventoryInputs`) | REQUEST-PATH | `RequirePermission(audit.read)`, `router.go:1247` | `TestCryptoInventory_OnlyAdminAndAuditorMayRead`, `TestRawStorageHandleRoutesRefuseOtherProjectCallers` |
| `server/http/handlers/crypto_inventory.go:232` | REQUEST-PATH | same | same |
| `server/http/handlers/crypto_inventory.go:251` | REQUEST-PATH | same | same |
| `server/http/handlers/rbac.go:280` (`GetRoleByName`) | REQUEST-PATH | `/roles` group `RequirePermission(roles.read)`, `router.go:1089` | `TestRawStorageHandleRoutesRefuseOtherProjectCallers`, zero-grant GET walk |
| `server/http/handlers/rbac.go:316` (`UpdateRole`) | REQUEST-PATH | `RequirePermission(roles.write)`, `router.go:1103` | `TestRawStorageHandleRoutesRefuseOtherProjectCallers` (asserts the role is unchanged), write walks |
| `server/http/handlers/rbac.go:633` (`GetPermission`) | REQUEST-PATH | `/permissions` group `RequirePermission(roles.read)`, `router.go:1118` | `TestRawStorageHandleRoutesRefuseOtherProjectCallers`, zero-grant GET walk |
| `server/http/handlers/secret_update_diff.go:332` (`updateSecretViaDiff`) | REQUEST-PATH | `EnforceSecretWritePermission` (`secret_update_diff.go:327`) and `RequireScopedSecretPermission(secrets.write, "id", update)`, `router.go:821` | `TestRawStorageHandleRoutesRefuseOtherProjectCallers` (asserts the name is unchanged) |
| `server/http/handlers/secrets_usage.go:144` (`refuseUsageRowsMFA`) | REQUEST-PATH | `RequireScopedPermission(secrets.read, ScopeFromQuery)`, `router.go:722`/`:723`; the read can only refuse | `TestRawStorageHandleRoutesRefuseOtherProjectCallers` (most-accessed and unused) |
| `server/http/handlers/shares_query.go:214` (`secretsProjectIDs`, MFA projects) | REQUEST-PATH | `RequirePermission(secrets.read)` on `/shares` (`router.go:855`) and `/groups/{id}/shares` (`:1069`); the read can only refuse | `TestRawStorageHandleRoutesRefuseOtherProjectCallers` |
| `server/http/handlers/users_roles.go:299` (`UpdateUserRoles`, role-id validation) | REQUEST-PATH | `RequirePermission(roles.assign)`, `router.go:1026` | `TestUpdateUserRolesRequiresRolesAssign`, `TestRawStorageHandleRoutesRefuseOtherProjectCallers` (asserts the roles are unchanged) |

### REQUEST-PATH, middleware (7): classified, not changed (OPT-READPATH-2)

These are the scope resolvers of the authorization middleware: they read the target row
to find its project and environment, and the decision runs on what they return. They
are the authorizer's input, not a read after it. Resolution errors go through
`handleScopeResolutionError`.

| Site | Class | Authorizer | Test |
|---|---|---|---|
| `server/middleware/auth.go:969` (`handleScopedSecretPermissionRequest`, `GetSecret`) | REQUEST-PATH (authorizer input) | itself: `RequireScopedSecretPermission` | `TestRawStorageHandleRoutesRefuseOtherProjectCallers` (secret PUT), write walks |
| `server/middleware/auth.go:1511` (`ScopeFromEnvParam`, `GetEnvironment`) | REQUEST-PATH (authorizer input) | itself: `RequireScopedPermission` | `scope_resolver_read_fault_test.go`, zero-grant and write walks |
| `server/middleware/auth.go:1532` (`ScopeFromSecretParam`, `GetSecret`) | REQUEST-PATH (authorizer input) | itself | same |
| `server/middleware/auth.go:1553` (`ScopeFromDeletedSecretParam`, `GetSecretIncludingDeleted`) | REQUEST-PATH (authorizer input) | itself | same |
| `server/middleware/auth.go:1573` (`ScopeFromShareParam`, `GetShareRecord`) | REQUEST-PATH (authorizer input) | itself | same |
| `server/middleware/auth.go:1581` (`ScopeFromShareParam`, `GetSecret`) | REQUEST-PATH (authorizer input) | itself | same |
| `server/middleware/auth.go:1600` (`ScopeFromRotationPolicyParam`, `GetRotationPolicy`) | REQUEST-PATH (authorizer input) | itself | same |

## 3. NEEDS DECISION: narrowing the capability

Nothing below is implemented. Each option shrinks what a new caller can get from
`Storage()`; the guard keeps the current set from growing in the meantime. Test files
use `Storage()` 532 times in 211 files (`rg`, approximate), which is what makes the
last option expensive.

| # | Option | Sites removed from the allowlist | Effort | Risk |
|---|---|---|---|---|
| A | Keep the status quo plus the guard (this PR). | 0 | none | Low: nothing grows without review, but the 59 stay a raw capability and the guard records each use by method (a handle passed to a callee is recorded as that callee, not followed into it). |
| B | Give the schedulers a narrow accessor (`core.SchedulerLocker()` returning only `WithSchedulerLock`; the anomaly detector gets its own constructor). `lockedRun` already needs nothing else. | 21 (all `server/scheduler_*.go`) | about half a day | Low: mechanical, scheduler tests cover it, no authorization behaviour changes. |
| C | Move the 15 HTTP handler reads into core methods that authorize (role/permission lookup, role-id validation, project-of-secrets for the MFA check, decider names). | 15 | 2 to 3 days | Medium: error codes and messages can drift. Needs the zero-grant and write walks, this PR's refusal test and an authzdiff run. |
| D | A typed, read-only scope-resolver interface (secret, environment, share, rotation policy lookups only) for the middleware resolvers and the gRPC `authorizeSecretScoped`/`authorizeShareScoped`. | 10 (7 middleware, 3 gRPC) | 1 to 2 days | Medium: touches `server/middleware`, owned by OPT-READPATH-2; must be coordinated with it. |
| E | After B to D, rename `Storage()` to `UnsafeStorage()` (or unexport it), leaving only lifecycle uses (shutdown, schema watch, boot wiring, encryptionops) behind a `core.Lifecycle()` accessor; tests move to `StorageForTesting()`. | all but about 6 | 3 to 5 days, mostly test churn | Medium: wide diff across 211 test files, so merge conflicts with every open PR touching tests. |

Recommendation: B now (cheap, removes 21 of 41 entries), C next, D together with
OPT-READPATH-2, E only once B to D have landed.
