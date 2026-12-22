# SQL-layer tenant oracle

A test-only wrapper over the `database/sql` driver (`internal/fuzzutil/sqltenant`)
that looks at every statement the storage layer executes and every row it
returns. It sits below the storage layer, so every existing fuzz target and test
that reaches the database is observed without being edited (the retrofit idea of
`internal/fuzzutil/retrofit`, applied one layer down).

This page is the inventory the wrapper is built on. The table list below is
checked against the GORM models by `TestInventoryMatchesModels`
(`internal/fuzzutil/sqltenant`): a model that gains or loses `project_id`, or a new
table, fails that test until this page is updated.

## What "tenant" is on main

A tenant is a **project**. The column is `project_id`. There is no separate tenant
or account column, and no database-level tenancy layer: ADR-103 (row level
security, `app.current_tenant`) is Accepted but not built
(`internal/storage/INVARIANTS.md`, INV-STORAGE-31; `docs/adr-103-tenancy-rls-second-layer.md`,
"Implementation deferred"). Tenant isolation is enforced in the application layer
(`internal/core` authorisation) and not in SQL.

## How the storage layer binds the tenant

- **Context:** every `Storage` method takes a threaded `context.Context`
  (INV-STORAGE-32, `ctx_threading_guard_test.go`), but the context carries **no
  tenant**. Nothing in the driver can learn the caller's tenant from production
  code.
- **Query parameter:** a project-scoped query binds `project_id` (or a
  `ProjectID` struct field) as an ordinary bind parameter. Many lookups are by
  object id only (`WHERE id = ?`): the caller's right to the object is decided in
  `internal/core` before the storage call.

Consequences for the oracle:

1. The statement rule ("a statement on a tenant table carries a tenant predicate")
   cannot be a hard failure on main: by-id statements are legitimate there. They are
   counted and grouped by shape (table, operation, WHERE columns) so a reviewer can
   allow-list a shape with a reason or see it as a candidate defect.
2. The row rule and the INSERT rule need the caller's tenant. The caller is supplied
   by a harness that knows it, through `sqltenant.WithCaller(ctx, ...)`. Without a
   caller in the context those two checks are inactive and the run says how many
   rows and inserts it could not judge.

## Tenant-scoped tables (column `project_id`)

Derived from `models.AllTestModels()` by `sqltenant.DeriveSchema`. NULL or zero in
the column is the platform-scope sentinel (ADR-103 section 1b) and is never a row finding.

<!-- INVENTORY:BEGIN -->
| table | class | reason |
| --- | --- | --- |
| `access_requests` | tenant | carries `project_id` |
| `access_review_campaigns` | tenant | carries `project_id` |
| `audit_events` | tenant | carries `project_id` |
| `break_glass_activations` | tenant | carries `project_id` |
| `connector_project_bindings` | tenant | carries `project_id` |
| `dynamic_secret_configs` | tenant | carries `project_id` |
| `dynamic_secret_leases` | tenant | carries `project_id` |
| `environments` | tenant | carries `project_id` |
| `group_roles` | tenant | carries `project_id` |
| `machine_identities` | tenant | carries `project_id` |
| `machine_identity_roles` | tenant | carries `project_id` |
| `notifications` | tenant | carries `project_id` |
| `project_invitations` | tenant | carries `project_id` |
| `project_memberships` | tenant | carries `project_id` |
| `rotation_policies` | tenant | carries `project_id` |
| `secret_dependencies` | tenant | carries `project_id` |
| `secret_nodes` | tenant | carries `project_id` |
| `user_groups` | tenant | carries `project_id` |
| `user_roles` | tenant | carries `project_id` |
| `access_review_items` | indirect | `environment_id` names `environments` (one join) |
| `anomaly_alerts` | indirect | `secret_node_id` names `secret_nodes` (one join) |
| `machine_identity_credentials` | indirect | `machine_identity_id` names `machine_identities` (one join) |
| `machine_identity_oidc_bindings` | indirect | `machine_identity_id` names `machine_identities` (one join) |
| `pending_audit_events` | indirect | `break_glass_activation_id` names `break_glass_activations` (one join) |
| `secret_access_logs` | indirect | `secret_node_id` names `secret_nodes` (one join) |
| `secret_access_schedules` | indirect | `secret_node_id` names `secret_nodes` (one join) |
| `secret_metadata_histories` | indirect | `secret_node_id` names `secret_nodes` (one join) |
| `secret_tags` | indirect | `secret_node_id` names `secret_nodes` (one join) |
| `secret_versions` | indirect | `secret_node_id` names `secret_nodes` (one join) |
| `projects` | global | D: the tenant itself, keyed by `id` |
| `api_clients` | global | A: principal or credential record |
| `api_tokens` | global | A: principal or credential record |
| `external_identities` | global | A: principal or credential record |
| `identity_providers` | global | A: principal or credential record |
| `login_attempts` | global | A: principal or credential record |
| `mfa_challenges` | global | A: principal or credential record |
| `mfa_recovery_codes` | global | A: principal or credential record |
| `mfa_secrets` | global | A: principal or credential record |
| `mfa_step_up_grants` | global | A: principal or credential record |
| `mfa_stepup_tokens` | global | A: principal or credential record |
| `password_histories` | global | A: principal or credential record |
| `password_resets` | global | A: principal or credential record |
| `personal_access_tokens` | global | A: principal or credential record |
| `sessions` | global | A: principal or credential record |
| `setup_tokens` | global | A: principal or credential record |
| `sso_login_states` | global | A: principal or credential record |
| `users` | global | A: principal or credential record |
| `web_authn_credentials` | global | A: principal or credential record |
| `web_authn_sessions` | global | A: principal or credential record |
| `groups` | global | B: RBAC definition; project scope is on the grant tables |
| `permissions` | global | B: RBAC definition; project scope is on the grant tables |
| `role_permissions` | global | B: RBAC definition; project scope is on the grant tables |
| `roles` | global | B: RBAC definition; project scope is on the grant tables |
| `alert_escalation_policies` | global | C: platform or operational record |
| `anomaly_config_records` | global | C: platform or operational record |
| `api_call_logs` | global | C: platform or operational record |
| `audit_checkpoints` | global | C: platform or operational record |
| `compliance_posture_snapshots` | global | C: platform or operational record |
| `deployment_stats_snapshots` | global | C: platform or operational record |
| `g_rpc_services` | global | C: platform or operational record |
| `hygiene_trend_snapshots` | global | C: platform or operational record |
| `notification_channels` | global | C: platform or operational record |
| `rate_limits` | global | C: platform or operational record |
| `recovery_key_records` | global | C: platform or operational record |
| `scheduler_lock_leases` | global | C: platform or operational record |
| `settings` | global | C: platform or operational record |
| `stats_snapshots` | global | C: platform or operational record |
| `system_metadata` | global | C: platform or operational record |
| `access_request_approvals` | global | F: no tenant column; not yet reviewed, the oracle cannot judge it |
| `connect_ref_grants` | global | F: no tenant column; not yet reviewed, the oracle cannot judge it |
| `legal_holds` | global | F: no tenant column; not yet reviewed, the oracle cannot judge it |
| `rejection_reason_templates` | global | F: no tenant column; not yet reviewed, the oracle cannot judge it |
| `risk_exceptions` | global | F: no tenant column; not yet reviewed, the oracle cannot judge it |
| `secret_acls` | global | F: no tenant column; not yet reviewed, the oracle cannot judge it |
| `secret_templates` | global | F: no tenant column; not yet reviewed, the oracle cannot judge it |
| `secret_version_comments` | global | F: no tenant column; not yet reviewed, the oracle cannot judge it |
| `share_records` | global | F: no tenant column; not yet reviewed, the oracle cannot judge it |
| `sod_policies` | global | F: no tenant column; not yet reviewed, the oracle cannot judge it |
| `tags` | global | F: no tenant column; not yet reviewed, the oracle cannot judge it |
<!-- INVENTORY:END -->

Class `global` is the allow-list of v1: the oracle never reports a statement on
these tables. The letter in the reason is the class: A principal or credential
data keyed by a user or machine id, B role and permission definitions, C platform
or operational records, D the tenant table itself, F tables with no tenant column
that nobody has reviewed yet. Class F is the honest gap: whether those tables hold
per-tenant data is a question for a follow-up review, not something this page
asserts. Class `indirect` has a tenant one join away; v1 does not judge them either
(a join is UNKNOWN by design).

## Existing isolation harnesses and what they miss

- `server/http/multitenant_isolation_fuzz_test.go` (REST) and
  `multitenant_isolation_grpc_fuzz_test.go` (gRPC): two disjoint principals against
  the real wired stack. Oracles are on **responses**: a cross-tenant read is never
  200, a list never names the other tenant, a by-id GET of a real and of a missing
  id look the same.
- `server/authzdiff`: differential check of route gates against the authorisation
  model, again on responses and decisions.

What both miss, by construction:

1. A statement that reads or writes another tenant's rows but whose result never
   reaches a response (a write, a count, a statement whose rows are discarded, a
   background path).
2. A response that is correct only because core filtered rows the storage layer
   should not have returned (over-fetch masked above storage).
3. Any path the two-principal world does not exercise: the oracle sits under all
   tests, not only these two targets.
4. Tenants beyond the fixed pair: the oracle judges the statement shape, so it
   does not depend on which two principals the target created.

What the SQL oracle itself does not see: indirect and class F tables, statements it
cannot classify (counted as UNKNOWN, never failed), and a caller it has not been told
about.

## Hooking and running

Production opens SQLite with a constant driver name and PostgreSQL through pgx
`stdlib.GetConnector`, so a test cannot swap the driver in place. The retrofit uses
a build overlay (`go test -overlay`) generated by
`internal/fuzzutil/sqltenant/overlay.sh`; it changes no file in the tree. Without
the overlay `KEYORIX_SQLTENANT_ORACLE` is reported as "not hooked" and the run is
unchanged.

Run it per package, one heavy package at a time:

```
o=$(internal/fuzzutil/sqltenant/overlay.sh)
KEYORIX_SQLTENANT_ORACLE=report KEYORIX_SQLTENANT_REPORT=<dir> \
  go test -overlay="$o" ./server/http/        # or ./internal/core/ ./internal/storage/
```

| `KEYORIX_SQLTENANT_ORACLE` | effect |
| --- | --- |
| unset or `0` | off; `TestMain` is `m.Run` unchanged |
| `report` (or `1`) | counts on stderr, one JSON report per test process in `KEYORIX_SQLTENANT_REPORT` |
| `enforce` | as `report`, and the run fails on any hit or when no connection went through the wrapper |

The committed seed replay of every fuzz target runs as part of the package's normal
`go test`, so no `-fuzz` flag is needed.

### What a report holds

Counts and normalised statement shapes (string and number literals replaced by `?`, see Limits
for double-quoted tokens), never a row value.
`untouched` is a statement that names no tenant table, `judged` a simple single-table
statement the oracle could decide, `unknown` one it will not guess at (join,
subselect, CTE, set operation, compound predicate, INSERT without a column list).
The UNKNOWN share is `unknown / (judged + unknown)`.

### Classifying a hit

A hit shape is classified by a person before it goes anywhere:

- **ARTEFACT**: issued by test scaffolding (state digests, fixtures), not by code under test.
- **ALLOW-LIST candidate**: a real statement that is tenant-free on purpose (principal-keyed
  role resolution, platform sweeps, audit-chain walks, counts for metrics). It goes into
  `DefaultAllowList()` with a reason, keyed by table, kind and the set of WHERE columns.
- **DEFECT candidate**: a statement reachable with caller-chosen input that returns or
  changes another tenant's data. It needs a reachability trace from a live entry point
  before it is raised; the oracle alone only says the predicate is absent.

A key-keyed lookup (`WHERE id = ?`) is a candidate for the last class until the check
that decides ownership above storage has been read for that call site.

### Limits

- Row and INSERT judging need a declared caller (`sqltenant.WithCaller`). The existing
  harnesses do not declare one yet, so a retrofit run judges predicates only.
- On PostgreSQL the wrapper hides the pgx `*stdlib.Conn` that the audit-chain pipeline
  asserts, so that path uses its fallback while the oracle is on.
- Tables classed as indirect or F in the inventory carry no tenant column and are not judged.
- A tenant comparison counts as a predicate only when it is a whole top-level `AND` conjunct
  (`project_id = ?`, `project_id IN (...)`, `project_id = ANY(...)`). `NOT`, `CASE`, `IS`,
  arithmetic or an `OR` around it make the statement UNKNOWN, never judged as scoped.
- `UPDATE t SET project_id = ? WHERE ...` (moving a row to another tenant) is judged on its
  WHERE clause only, not on the new tenant value.
- Normalisation replaces string literals and numbers with `?`, but a double-quoted token is kept
  as an identifier. A dialect that accepts double-quoted string literals (SQLite) could carry
  one into a report's example; the GORM layer emits bind parameters only, so none is expected.

### Red proof

`internal/fuzzutil/sqltenant/redproof.sh` runs a probe test
(`TestSQLTenantOracle_ProjectMembershipListIsTenantScoped`) on the tree and again with
a scratch copy of `internal/storage/store/local_memberships.go` in which
`ListProjectMemberships` has lost its `project_id` predicate. The probe must pass on the
tree and fail on the copy; the script exits non-zero otherwise.

## Retrofit results

One run per package with the overlay, `KEYORIX_SQLTENANT_ORACLE=report`, the whole package
including the committed seed replay of its fuzz targets. Counts are for the main test
process of each package; a run adds no failure in any of the three.

| package | connections | statements | untouched | judged | unknown | unknown share | hit shapes | hit statements |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `server/http` | 1454 | 2928215 | 2137824 | 674743 | 115648 | 14.6% | 112 | 602680 |
| `internal/core` | 9207 | 3358966 | 2673082 | 524555 | 161329 | 23.5% | 148 | 438734 |
| `internal/storage` | 776 | 232843 | 214136 | 10692 | 8015 | 42.8% | 29 | 7146 |

The unknown share is `unknown / (judged + unknown)`. Rows returned are counted but not
judged (see Limits): no harness declares a caller yet.

Hit shapes were classified as an allow-list candidate (audit-chain access, whole-table
sweeps, counts), or a triage item (a lookup keyed by id or by another attribute, where the
check that decides ownership sits above storage). No hit is raised as a defect: a defect
needs a declared caller or a reachability trace, and neither exists in this retrofit. The
per-shape list is kept in the private report.

The first follow-up is to propagate the caller from the multi-tenant fuzz harnesses to
the storage context, which turns on row and INSERT judging.

### PostgreSQL

`internal/storage` was also run with `KEYORIX_TEST_PG_DSN` set (a per-session database, dropped
afterwards), so the Postgres connector path is wrapped: 1737 connections, 385970 statements,
349779 untouched, 11762 judged, 24429 unknown (67.5%), 31 hit shapes, 8373 hit statements.
The run passes. The larger unknown share is joins (21416, against 5753 on SQLite) issued by
the Postgres-only tests; they are counted and never fail the run. `server/http` and
`internal/core` were not run on Postgres in this pass.
