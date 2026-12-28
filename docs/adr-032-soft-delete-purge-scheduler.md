# ADR-032: Soft-delete retention + purge scheduler

**Status:** Accepted
**Date:** 2026-06-10
**Context:** The config has carried dormant `SoftDeleteConfig{Enabled,
RetentionDays}` and `PurgeConfig{Enabled, Schedule}` blocks that nothing reads.
Users, projects, and environments already soft-delete (GORM `DeletedAt`) with
restore endpoints, so soft-deleted rows accumulate forever with no lifecycle.

## Context

Soft delete is a safety net (a restore window after an accidental delete), but
without a purge step the rows live indefinitely. That is both a storage-hygiene
problem and a compliance one: GDPR/NIS2 erasure expects that a deleted record is
*actually* removed after a bounded grace period, not retained forever. Three
entities already soft-delete via `DeletedAt`: `users`, `projects`,
`environments`. (Secrets currently hard-delete and use a `Status` field, not
`DeletedAt` — giving secrets a `DeletedAt` soft-delete is a separate, larger
change that touches every secret query; it is a tracked follow-up, and the purge
scheduler will cover it for free once it lands.)

## Decision

Wire the dormant config into a **purge scheduler**: a background job that
hard-deletes soft-deleted rows whose `deleted_at` is older than the retention
window.

- **`SoftDeleteConfig.RetentionDays`** — the grace period; soft-deleted rows are
  purged once `deleted_at < now − RetentionDays`. Defaults to 30 days when unset.
- **`PurgeConfig.Enabled`** — opt-in. **Default off**: a hard delete is
  irreversible, so an operator must explicitly enable it. With it off the
  scheduler never runs and behaviour is unchanged (soft-deleted rows persist).
- **`PurgeConfig.Schedule`** — the run interval, parsed as a Go duration
  (e.g. `24h`, `6h`). Defaults to 24h.

A `KeyorixCore.PurgeExpiredSoftDeletes(ctx, before)` orchestrates per-entity
hard deletes (`PurgeDeletedUsersBefore` / `…ProjectsBefore` /
`…EnvironmentsBefore`, each `Unscoped().Where("deleted_at < ?").Delete`,
returning a count) and emits one **system-actored** `data.purged` audit event
with the counts. The scheduler goroutine in `main.go` mirrors the existing
anomaly-detection ticker (run-once-on-start + ticker + `ctx.Done()` shutdown),
guarded by `PurgeConfig.Enabled`.

Each entity is purged independently on its own `deleted_at` — no cascade logic
in the purge (a soft-deleted project's environments carry their own
`deleted_at` and are purged by their own query). This keeps the job simple and
idempotent.

**Correction 2026-12-24 (INFOSEC-DOCS-TRUTH-1), to the paragraph above and to the last Consequences bullet (original text kept):** "no cascade logic in the purge" describes how rows are *selected* (each entity on its own `deleted_at`). It is not true of what a purge *deletes*. Each purge also removes the rows that depend on what it removes: a secret purge (`PurgeDeletedSecretsBefore`, `internal/storage/store/local_purge.go`) deletes the secret's ciphertext-bearing versions, dependency edges, ACL grants and references in the same transaction before the node rows, so a reader of this ADR alone must not conclude that versions survive a purge; a project purge also hard-deletes machine-identity role grants at the project (#2795); a user purge cleans up the user's secret ACL grants. `docs/project-soft-delete-lifecycle.md` has the table of what each child does on soft-delete, restore and purge. Secrets are also no longer a follow-up: `secret_nodes` have their own soft-delete and purge.

- Operators get a real retention lifecycle: a configurable grace period, then
  permanent removal — the GDPR/NIS2 "erasure after grace" story, opt-in.
  **"Permanent removal" means removal from the live database only: see "Decision note
  2026-12-25" at the end of this ADR.**
- Default-off means no behaviour change for anyone who doesn't enable it, and no
  surprise data loss.
- The purge is irreversible by design; the retention window is the only safety
  net, so the default (30 days, off) is conservative.
- Secrets soft-delete + restore (replacing the hard delete) is a follow-up; when
  it lands, adding `secret_nodes` to the purge is a one-line extension.

## Amendment (RETENTION-1): the purge date is exposed, frozen at deletion, and never undercut

A soft-deleted secret now carries `purge_at` (UTC): `deleted_at` + its per-secret
`retention_override_days`, else the `soft_delete.retention_days` in force when it was
deleted. It is returned as `purge_at` in `GET /projects/{id}/secrets/deleted`, as the
`Keyorix-Purge-At` header of the (still 204) `DELETE /secrets/{id}`, and as
`DeleteSecretResponse.purge_at` over gRPC; the CLI (`secret delete`, `secret trash`) and
the web Recycle bin show it. No `api_version` bump: every change is additive.

**Rule when the window changes after a deletion:** the date shown is the date used. The
purge honours the frozen `purge_at` and ignores the current `retention_days`, so shortening
the window never purges a secret earlier than the date an operator was told, and
lengthening it never defers that date. A changed window affects deletions made after the
change. Why not recompute from the live config (the previous behaviour): the date on screen
would change under the operator, and a shortening would silently remove a secret that the
UI had promised was restorable. Secrets deleted before this amendment have no frozen date
and keep the live-config rule (their shown date is `deleted_at` + the current window).
Invariant: `INV-STORE-secret-purge-never-before-shown-date`.

**Mixed-version rollout (ADR-101).** An epoch-1 binary does not know `purge_at`: its
`RestoreSecret`/`RestoreProject` do not clear it and its `DeleteSecret` does not re-stamp
it. On a shared database a restore + re-delete on an old replica would leave the first
deletion's date in place and the new purge job would hard-delete (irreversibly) before the
date shown for the second deletion. The column is therefore NOT additive-and-safe, and
`minCompatibleSchemaEpoch` is raised to 2 with this change: an epoch-1 binary refuses to
start against a migrated database (`TestCurrentSchemaEpoch_Is9_SeeADR101`). Consequence:
a rolling upgrade must not leave epoch-1 replicas running after the first epoch-2 replica
migrates (they exit at their next start, and a one-release rollback is no longer possible
without restoring the database). Secrets deleted before the upgrade have no `purge_at`
and follow the live window, so the UI states that date can still move.

## Decision note 2026-12-25 (Andrei; INFOSEC-DOCS-DATA-1): what a purge removes, and what it does not

The body and the Consequences above say "actually removed" and "permanent removal". Both are
true of the live database only. This is the sentence we tell a customer about deletion, decided
by Andrei on 2026-12-25 (audit FABLE-INFOSEC-DATA-1, findings F2 and F3); nothing stronger is
supported by the code today:

> A deleted secret can be restored for the retention period (30 days by default). After that, if
> the purge job is enabled (it is off by default), the secret and all its versions are removed from
> the live database. Copies remain in every backup taken before the purge, for as long as you keep
> those backups, and in any system the value was exported or synced to. The audit trail keeps the
> record that the secret existed and who used it.

What each part rests on (checked on `origin/main` `f83c692a2`):

- 30 days by default: `SoftDeleteConfig.GetRetentionDays` (`internal/config/config_retention.go`);
  the purge job is opt-in, `PurgeConfig.Enabled` defaults to false (decision above).
- The secret and all its versions: `PurgeDeletedSecretsBefore`
  (`internal/storage/store/local_purge.go`) deletes the `secret_versions` rows, dependency
  edges and ACL grants in the same transaction as the secret node (correction 2026-12-24 above).
- Copies in backups: a backup archive holds the database and the wrapped DEK, and opens with the
  master passphrase (or KMS key) that was current when it was taken. No later purge, DEK rotation
  or passphrase change reaches an archive (`docs/operator/known-limitations.md`, "A backup archive
  is bound to the master passphrase it was taken under"). Keyorix has no archive retention of its
  own: how long archives are kept is the operator's setting.
- The audit trail: `audit_events` and `secret_access_logs` keep naming a purged secret
  (`backupfmt.HistoricalReferences`, `internal/backupfmt/historical_refs.go`); the purge does not
  touch audit rows.

Consequences of this note: a value is destroyed only when the last archive taken before the purge
is destroyed; a value that leaked is rotated at its source, not deleted. The customer-facing text
and the remaining detail (database free pages, WAL, old versions, personal data in audit rows)
are in [data-lifecycle.md](data-lifecycle.md).

## Decision note 2026-12-28 (ENV-PURGE-REFS-1): an environment waits for the rows that still name it

Brief decided by Andrei on 2026-12-25; the hold on secret nodes below is the session's choice,
put to him for review in the PR.

The environment purge now deletes, in one transaction, every row that names the environment and
has no life of its own: role grants scoped to it, its dynamic-secret configs and their leases, and
its rotation policies. Before, it deleted only the environment row, and restore's mandatory
dangling-reference check refused every later backup. Access-review items keep naming it as
review evidence (`backupfmt.HistoricalReferences`).

Two kinds of row hold an environment back instead of being deleted with it:

- a dynamic-secret lease that is still `active` or `revoke_failed` (it may hold a credential on
  the target; the expired-lease sweep finishes it);
- any secret node (secret or folder) that names it, soft-deleted or not. A secret has its own
  `deleted_at` and retention override, so the environment purge must not take it; and purging
  the environment under it would leave `secret_nodes.environment_id` dangling, and a later
  environment given the same id would show the secret.

The retention run now purges secrets before environments, so an environment whose secrets were
deleted with it goes in the same run.

This narrows the independence rule of the Decision above (INV-CORE-29) in one case: an
environment past its window is still purged on its own `deleted_at`, never because its project
was, but it now waits while one of these rows names it. No purge cascades into an entity that has
its own `deleted_at`. Guards: `internal/core` `TestPurgeExpiredSoftDeletes_EntitiesPurgedIndependently`;
`internal/storage/store` `TestPurgeDeletedEnvironmentsBefore_HeldBack`;
`internal/backupfmt` `TestEnvironmentReferencesAreClassified`.
