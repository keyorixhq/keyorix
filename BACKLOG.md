# Keyorix Backlog

Working list of upcoming and deferred work. Newest decisions at the top of each
section. For architectural rationale see the ADRs (`docs/` and
`keyorix-private/adrs/`).

## In progress / next

- **`osv-scanner.yml` is configured `fail-on-vuln: false`.** Found while
  investigating why keyorix-sdks' `SCA scan` (OWASP dependency-check)
  reported green with `continue-on-error: true` masking a real
  `NoDataException` — checked keyorix's own `dependency-check`/
  `osv-scanner`/`trivy` workflows for the same pattern. keyorix has no
  `dependency-check` workflow (Go repo, uses `cyclonedx-gomod`/
  `govulncheck` instead). `trivy.yml` is `scanners: misconfig` only, no
  CVE database dependency, not the same risk shape. But
  `.github/workflows/osv-scanner.yml`'s `scan` job sets
  `fail-on-vuln: false` explicitly — the job cannot fail on the exact
  condition (a real vulnerability finding) it exists to catch, structurally,
  not as a side effect of a broken data source the way keyorix-sdks' issue
  was. It is **not** a required status check on `keyorix/main` (confirmed
  via the branch protection API), so unlike keyorix-sdks it is not
  currently a false control gating merges — but a scanner configured never
  to fail is a scanner nobody reads, and every PR gets an unread signal.
  Decision on what `osv-scanner.yml` should actually do (fail on
  high/critical, fail only above some threshold, stay advisory-only but say
  so explicitly in its job name, something else) is left open — not made
  here, not changed here.

## Backlog

### Other
- **ADR-130 UI audit: apply the humane-interface / cognitive-load rules to the web UI** — Proposed
  2026-12-07 (direction from Andrei). One audit of the primary pages and the first-run path (counted cost
  per task, modes, decisions the product could take, places work can be lost, errors without a next
  step), then ranked one-PR changes. Same audit for the CLI and DashDiag. See
  [`docs/adr-130-humane-interface-cognitive-load-budget.md`](docs/adr-130-humane-interface-cognitive-load-budget.md).
  Status 2026-12-30: the audit of the web UI and CLI ran on 2026-12-16 and its first fixes merged
  (#5691-#5696: menu entries, one create-secret form, no close on outside click, share expiry
  default, MCP and Kubernetes pages, machine-identity role grants). Still open: the ADR itself is
  Proposed, the remaining UI/CLI copy changes, and the same audit for DashDiag.
- **k8s-sync: cache the resolved secret id between sync passes** — Proposed 2026-12-12 (decision by Andrei:
  accept the extra audit event for now, record this). After `adr-133` (PR #5497) the agent looks a secret up
  by name once per mapping per pass, which writes one extra `secret.metadata_read` event: 288 a day per
  mapping at the default 5 minute interval, doubling the agent's audit volume. Cache the id (per mapping) and
  look up by name again only when the value read answers 404, or when the value answer names a different
  secret than requested: the value read must then also compare the returned name, not only id, project and
  environment, or a renamed or recreated secret would be served under the old ref. Take it up when the
  activity feed noise or audit volume starts to matter. Needs a red/green test for the rename case.
- **k8s-sync: evaluate `GET /api/v1/secrets/value?ref=project/environment/name` instead of by-name + value** —
  Proposed 2026-12-12 (decision by Andrei: record, not now). One request and one audit event instead of two,
  and the answer carries id, project, environment and expiration, so expiry warnings survive. Open points:
  the ref takes the project NAME while the agent holds a numeric id, and the server resolves the project per
  call (heavier, and a name reused by another project between calls is a read of the wrong project). Decide
  between this and the id cache above before building either; they remove the same audit event.
- **Refactor candidates (cyclomatic complexity)** — see
  [`docs/REFACTOR-CANDIDATES.md`](docs/REFACTOR-CANDIDATES.md). 55 functions
  above CCN 15 (`lizard`-generated, 2026-07-30), worst outliers
  `migrateDatabase` (CCN 182) and `initializeCoreService` (CCN 108). Not a
  dedicated-sweep item — fix opportunistically when already touching one of
  these functions.

## Done (moved out of the active list 2026-12-30)

Finished work that used to sit under "In progress / next", kept verbatim as the record.

- **Release SBOMs now cover the frontend embedded in the server binaries
  (ADR-073).** The per-binary-family SBOMs from the entry below
  (`keyorix_sbom.cdx.json`, `keyorix-server_sbom.cdx.json`) covered only the
  Go module graph — accurate until ADR-070 merged the frontend in and
  `server/webui/embed.go` started baking the built React dashboard into the
  four server binaries via `go:embed`. `make release`/`make sbom` now
  generate one Go SBOM per binary (8 total, e.g.
  `keyorix-server_darwin_arm64_sbom.cdx.json`) plus one shared,
  production-scope frontend SBOM (`keyorix-server_frontend_sbom.cdx.json`,
  filtered from cdxgen's full pnpm dependency tree against `pnpm list --prod`,
  125 of 478 components) linked from all four server SBOMs via a hashed
  CycloneDX `externalReferences` entry. `release.yml` now also sets up
  Node/pnpm (a pre-existing gap — `populate-webui-dist` needed it before this
  change too, undiscovered until wiring in the frontend SBOM step surfaced
  it) and installs `cdxgen@12.8.2` pinned. SECURITY.md and RELEASING.md
  updated to describe the actual 9-SBOM artifact set. Verified: a full
  `make release` run produces all 17 dist/ files (8 binaries + 9 SBOMs),
  every entry in `checksums.txt` checksum-verifies, all 9 SBOMs validate as
  CycloneDX 1.6 against the official schema, the frontend SBOM contains real
  production packages (react, zustand, axios, ...) and excludes dev tooling
  by name (eslint, vite, playwright, vitest, typescript, prettier all
  confirmed absent), the CLI SBOMs are unchanged in content (Go-only, no
  frontend contamination), and the embedded hash in all four server SBOMs'
  `externalReferences` matches the frontend SBOM's actual SHA-256 exactly
  (recomputed independently, not just checked for presence).

- **Deleted the orphaned `keyorixhq_keyorix-web` SonarCloud project.**
  ADR-070's Sonar setup was reversed: `web/` is analyzed as part of the
  single `keyorixhq_keyorix` project (see ADR-070 Consequences) rather than
  its own project, because the separate-project setup required an org-admin
  rebind that never happened and permanently failed SonarCloud on every PR
  touching `web/**`. `keyorixhq_keyorix-web` had nothing pointing at it;
  deleted via the SonarCloud UI (org-admin action). Verified via the
  SonarCloud API: `GET api/components/show?component=keyorixhq_keyorix-web`
  now returns "Component key 'keyorixhq_keyorix-web' not found".

- **Per-binary CycloneDX SBOMs for release binaries.** Reimplemented commit
  `9eceffe4`'s intent (it had drifted too far from current `Makefile`/
  `release.yml` — 14 commits touched those files since it forked — to
  cherry-pick cleanly): `make release` now generates a CycloneDX 1.6 SBOM per
  binary (`keyorix_sbom.cdx.json`, `keyorix-server_sbom.cdx.json`, via
  `cyclonedx-gomod app` in app mode) before the checksums step, so both are
  covered by `checksums.txt` and uploaded with the existing `dist/*` glob. A
  standalone `make sbom` target does the same outside a full release.
  `release.yml` installs `cyclonedx-gomod@v1.10.0` (confirmed still the
  latest available version) on PATH first. SECURITY.md documents this.
  Verified: ran the actual tool locally, not just the Makefile syntax — both
  SBOMs are valid CycloneDX 1.6 with real dependency graphs (112/125
  components for CLI/server) and full license evidence (112/112 and
  125/125 components carry `evidence.licenses`), and a full `make release`
  run confirms both SBOM files land in `checksums.txt` and the web-UI
  placeholder restore still leaves a clean working tree.

- **Verified: the two gitleaks findings flagged as possibly re-flagging from
  the `keyorix-web` import (ADR-070) do not.** Ran `gitleaks detect --source .
  --verbose --redact --log-opts="HEAD"` (CI's exact invocation) against
  current history: "no leaks found". The path-based allowlist patterns added
  to root's `.gitleaks.toml` during the merge cover it.

- **`stunit` connection-pool safety fix (ADR-069 investigation closed).**
  `server/http/handlers/secret_templates_unit_test.go`'s `newFailingSTHandler`
  was missing `SetMaxOpenConns(1)` on its `cache=private` in-memory SQLite
  connection — the same class of gap already fixed in
  `internal/storage/store/local_transaction_test.go` and
  `local_usage_test.go` for the identical pattern (`cache=private` gives each
  new physical connection its own empty database; without pinning to one
  connection, a pool-rotated connection from a later handler call in the same
  test could see neither the migrated schema nor the seed row). Fixed to
  match. The originally-reported symptom — an actual on-disk file named
  `stunit` (no counter suffix) — could **not** be reproduced despite an
  extensive attempt: isolated `database/sql` DSN test, isolated
  GORM+dialector+AutoMigrate test, this file's tests run alone, the full
  `server/http/handlers` package, all four both with and without `-race`,
  and on both macOS and Linux (`golang:1.26.5-alpine`, matching the CI
  runner). No other file in the repo uses this DSN pattern. Most likely a
  one-off/environmental artifact from whenever it was originally observed,
  not a live, reproducible bug in the current code — closing the
  investigation rather than leaving it open indefinitely, but flagging that
  if a stray `stunit` file is ever seen again, this fix's own reasoning
  (connection-pool rotation touching a "private" cache) is the first thing
  to revisit, not the DSN string construction, which was verified correct
  across every reproduction attempt.

- **OpenAPI sync (RBAC scope fields)** — `project_id` / `environment_id` are
  documented on `POST /user-roles`, `PUT /users/{id}/roles`, and
  `POST /groups/{id}/roles` in `server/http/handlers/openapi.yaml`. Shipped in
  PR #1152, before this item was added to the backlog below — stale entry
  removed.
- **FinOps / billing report** — `GET /api/v1/admin/billing/report?from=&to=` and
  `keyorix billing report --from --to` CLI command. Date-range per-project
  breakdown: secret counts, reads, writes, rotations, unique human users, machine
  reads. Gated behind `FeatureBilling = "billing"` license feature.
  `internal/core/billing.go`, `internal/storage/store/local_billing.go`,
  `server/http/handlers/admin_billing.go`, `internal/cli/billing/`.
  PR [#1227].
- **Dashboard stat-card trends** — `DeploymentStatsSnapshot` extended with 4 new
  metrics (audit logins, secret reads, failed auth attempts, inactive users);
  `DashboardStats` gains 8 prev+trend fields for all 6 deployment metrics.
  `saveDeploymentSnapshot` wires full trend computation. PR [#1226].
- **Secret `--type` update via CLI** — `UpdateSecretRequest.Type` wired through
  core → HTTP handler → CLI `keyorix secret update --type`; audit diff records
  before/after. PR [#1225].
- **Password expiry hard gate** — `enforcePasswordExpiryGate` wired into `Login`
  and `VerifyMFALogin`: when `max_age_days` is exceeded for an active user, the
  account state is transitioned to `password_reset_required` before the session is
  minted, so `EnforceAccountRestriction` blocks all subsequent API requests.
  Fails closed on storage error. ADR-025. Commit 871cc520.
- **Scoped list UX** — ACL-only users (no project role) now see their
  per-secret / per-folder ACL-granted secrets on both scoped
  (`?project_id=X`) and unfiltered `GET /secrets` requests. Previously
  the scoped path returned 403 and the unfiltered path returned an empty
  list; both now call `ListSecretsWithSharingInfo` which already enforces
  access through owned + ACL-granted filtering. PR #1151.
- **RBAC Phase 3 — per-folder / per-secret ACLs** — `internal/core/secret_acl.go`:
  `SecretACL` model + `GrantSecretACL` / `RevokeSecretACL` / `ListSecretACLs` /
  `HasSecretACL`; folder-grant inheritance walks the ancestor chain
  (`GetSecretAncestors`). Storage: `ListSecretACLsByUser` inverse query. Listing
  integration in `getACLGrantedSecretsWithSharingInfo` with BFS folder expansion.
  HTTP handlers in `secret_acl_handler.go`. ADR-066.
- **RBAC Phase 3 — project-scoped Group membership** — `UserGroup.ProjectID`
  scopes memberships to a project (`0` = global). `RemoveUserFromGroup` and
  `applyGroupMembershipChanges` carry the scope; authz inheritance already
  resolves correctly.
- **CLI scope flags** — `--project` / `--environment` on `keyorix rbac assign-role`
  and `remove-role`; `--environment` requires `--project`. Group role commands
  carry the same flags.
- **Rotation policy execution** — background sweep (`rotation_reminders.go`)
  calls `EvaluateRotationPolicies` on a schedule wired in `server/main.go:1016`;
  `RunAutoRotation` executes wave-ordered auto-rotate jobs.
- **gRPC services** — all 13 services in `server/grpc/services/` are fully
  implemented; `UnimplementedXxxServer` embedding is the Go forward-compat
  pattern, not a stub.
- **RBAC PK rebuild migration** — `migrateDatabase` now detects when
  `user_roles`/`group_roles` carry the old `(user_id, role_id)` or
  `(user_id, role_id, project_id)` primary key (from GORM-created pre-Phase-2
  installs) and rebuilds it to the full four-column composite PK
  `(user_id/group_id, role_id, project_id, environment_id)`. SQLite uses a
  CREATE/INSERT/DROP/RENAME recreation; Postgres uses DROP CONSTRAINT / ADD
  PRIMARY KEY. Runs after the Phase 2 NULL-normalise block; idempotent on every
  subsequent boot. Added in `internal/storage/factory.go`
  (`rebuildRolePKIfNeeded`, `rebuildRolePKSQLite`, `rebuildRolePKPostgres`).
- **RBAC Phase 2 — environment-scoped enforcement.** Permissions are resolved
  per-request against the target project/environment (`core.Authorize`), with
  group inheritance and a global `admin`/`super_admin` bypass. `UserRole`/
  `GroupRole` carry `ProjectID`/`EnvironmentID` (`0` = global) in a composite PK;
  migration `008` adds the column for existing DBs. HTTP routes enforce via
  `middleware.RequireScopedPermission` (path-resolved scope) or in-handler
  `Authorize` (body-resolved scope). Bootstrap now seeds an `editor` role.
- **RBAC Phase 1** — real DB-backed role/permission management, service accounts,
  rotation-policy CRUD, user-role assignment.
- **ADR-020** — project detail page (frontend, `web/`). Status corrected 2026-12-30: Accepted,
  as-built ([`docs/adr-020-project-detail-page.md`](docs/adr-020-project-detail-page.md)); the old
  entry read: **ADR-020** — project detail page (frontend, `web/`), still Proposed.

[#1225]: https://github.com/keyorixhq/keyorix/pull/1225
[#1226]: https://github.com/keyorixhq/keyorix/pull/1226
[#1227]: https://github.com/keyorixhq/keyorix/pull/1227
