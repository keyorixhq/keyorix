# Operator known limitations

What a pilot operator can meet today that the product does not do, or does only in part. Each
entry says what you see, whether data or access decisions are affected, the workaround, where it
is tracked and when the fix is due. Every entry was re-checked against `origin/main`
(`95085b82b`, 2026-12-01) in the code or the test named in it; the anomaly-detection,
password-KEK salt and CAPTCHA entries were checked against `7d6f84d9d` (2026-12-02). Update
this page when a decision lands.

The status of every runbook gap, with the command or test that proves it, is in
[pilot-runbook-gaps.md](pilot-runbook-gaps.md).

## Keys and audit chain

- **What `audit verify` proves on PostgreSQL: a whole-database rollback is not detected.**
  `keyorix audit verify` and `keyorix-server admin verify-audit` detect a changed, inserted,
  deleted or reordered audit event still in the database, and a cut of the newest events while a
  signed checkpoint, high-water mark or verification-state trace of them survives. They do not
  detect the restore of the whole database to an earlier consistent point (a snapshot, an older
  dump, point-in-time recovery) made while no server runs: the events written after that point
  are gone without trace, and the next checkpoint certifies the shorter trail. A server that keeps
  running through such a restore detects it at its next verification or checkpoint and records
  the failure. SQLite is in the same position for `audit verify`: its witness file is read only by
  `admin restore` and `accept-loss`.
  - You see: `Audit chain: VALID` after such a restore.
  - Data or access: revocations, role changes and secret changes made after that point are undone
    with the trail, and nothing in the database shows it.
  - Workaround: run `keyorix-server admin audit export-checkpoint --output <new file>` on a
    schedule, keep the files off the host on write-once media, and check with
    `admin verify-audit --anchor <newest file> --checkpoint-key-file <key>`: a rollback to any
    point before that export reads BROKEN. Events written after the newest export are not
    covered. Keep the anchors on a different volume from the database, or a snapshot rolls them
    back too.
  - Tracked: #5016, design in [ADR-127](../adr-127-published-audit-anchors-rollback-detection.md)
    (Accepted 2026-12-03, not implemented). Fix trigger: ADR-127 implementation steps 1-5 shipped.
- **No marked chain-segment restart after a verified break.** `admin audit accept-loss` seals rows
  that are gone; a break caused by a modified row stays broken in every report and every
  checkpoint stays refused.
  - You see: `that is a modified row, not a lost one` from `accept-loss`; `BROKEN` in every
    `audit verify`.
  - Data or access: no data is lost and no access decision changes; the chain cannot be
    declared valid again.
  - Workaround: keep running on the broken chain, or restore a known-good archive
    ([audit-chain-break-runbook.md](audit-chain-break-runbook.md) sections 7 and 8).
  - Tracked: #4824. Fix trigger: none set.
- **No command reverses a DEK rotation.**
  - You see: `keyorix-server admin encryption --help` lists no such command.
  - Data or access: none until you need to go back; going back loses the writes made since.
  - Workaround: take a backup before rotating; to go back, restore that archive, otherwise roll
    forward ([key-rotation-runbook.md](key-rotation-runbook.md), "Gaps in the product today").
  - Tracked: #4823. Fix trigger: none set.
- **KEK rotation and older backup archives: not tested.** The effect of `rotate-kek` on
  backup-manifest signing for archives taken before the rotation has not been exercised.
  - Workaround: take a fresh backup right after every KEK rotation and rely on that one.
  - Tracked: [pilot-runbook-gaps.md](pilot-runbook-gaps.md) row 4c. Fix trigger: none set.
- **No warning when replicas use the password KEK provider without a shared `kek.salt`.** Every
  replica must have the same master passphrase **and** the same `kek.salt` and DEK file
  (ADR-039). Nothing checks this when the configuration is loaded: a replica that is missing
  `kek.salt` generates a new random one on start (`ensureSaltExists`) and then cannot unwrap
  the DEK.
  - You see: `failed to unwrap DEK — wrong passphrase or corrupted key file` on that replica,
    although the passphrase is right.
  - Data or access: that replica does not start; nothing is written with a wrong key and the
    other replicas are not affected.
  - Workaround: copy the DEK file, `kek.salt` and `keyset.manifest.json` to every replica's key
    directory before its first start ([multi-replica-keys.md](../multi-replica-keys.md)), or
    use the `file` or `env` key provider, which needs no salt (ADR-039).
  - Tracked: ADR-039, "Deferred". Fix trigger: none set.

## Emergency access

- **Break-glass degraded mode was never captured against a failing audit log.** Activation, list
  and revoke are covered by `TestBreakGlass_ActivateListRevoke`; the degraded-mode and
  last-resort sections of [break-glass-runbook.md](break-glass-runbook.md) were never captured
  against a failing audit log. Break-glass is off by default (`break_glass.enabled`).
  - Tracked: [pilot-runbook-gaps.md](pilot-runbook-gaps.md) row 3. Fix trigger: none set.

## Sign-in and sessions

- **The CLI cannot complete a WebAuthn passkey second factor.** An account whose only second
  factor is a passkey cannot sign in with `keyorix login`.
  - You see: `this account's only second factor is a WebAuthn passkey, which this CLI cannot
    complete` (`cli/cmd/login.go`).
  - Data or access: access only; the account is not locked and nothing is exposed.
  - Workaround: sign in with the web UI, or create a personal access token there and set
    `KEYORIX_TOKEN` for CLI use (the CLI's own error says so). WebAuthn is for interactive
    human login, not for PAT, machine or OIDC paths.
  - Tracked: ADR-036, "Deferred". Fix trigger: none set.
- **WebAuthn policy is fixed.** The only settings are `webauthn.rp_id`, `rp_display_name` and
  `rp_origins`. There is no "remember this device" skip, no per-credential user-verification
  policy and no attestation-format allowlist.
  - Data or access: none; these are missing options, not a weaker check.
  - Tracked: ADR-036, "Deferred". Fix trigger: none set.
- **If revoking an account's sessions or tokens keeps failing, the account stays blocked but
  the leftover rows stay in storage.** Suspending or deactivating an account, requiring a
  password reset, reissuing a one-time password and migrating a user to a machine identity sweep
  the account's sessions and personal access tokens inside the same transaction. Each step is
  retried once; a failure that persists never rolls the state change back (a narrowing decision
  is not blocked).
  - You see: a `SECURITY:` line in the server log and an `auth.session_revocation_failed` audit
    event on the account (`INV-CORE-account-state-revocation-errors-reported`).
  - Data or access: the account itself is blocked, and a leftover session is refused while it
    is blocked, but the rows stay in storage. When no per-user cache evictor is wired, the
    cached auth entries are not evicted either (the log line says so).
  - Workaround: the audit event text says "review manually": check the account's sessions and
    tokens before you reactivate it.
  - Tracked: `internal/core/INVARIANTS.d/INV-CORE-account-state-revocation-errors-reported.md`
    ("Not covered"). Fix trigger: none set.

## Brute-force protection

- **The per-IP login limit does not stop a many-IP attack by itself.** One IP is throttled
  across all replicas once its failed attempts reach the budget (ADR-040), so a distributed
  attack is bounded per IP, not as a whole. What bounds it per account is the account lockout
  (`internal/core/login_lockout.go`: after `MaxAttempts` failed password logins within a
  window, the account locks for an exponentially backing-off cooldown, and a correct password
  is refused while the lock is active).
  - You see: logins from the limited IP refused; a locked account refusing even the right
    password.
  - Data or access: a many-IP attack against one account can lock that account out until the
    cooldown ends or an admin unlocks it; no data is exposed by this.
  - Workaround: enforce request-rate limiting at your load balancer, API gateway or WAF, as
    ADR-040 advises. There is no CAPTCHA challenge on sign-in: no CAPTCHA code exists in the
    Go, web or Helm sources (`rg -i captcha` finds nothing outside the docs).
  - Tracked: ADR-040, "Deferred" (its per-account lockout and backoff items have since
    shipped; the CAPTCHA item has not). Fix trigger: none set.

## Monitoring and alerting

- **Anomaly detection cannot be switched off; only the alert push is opt-in.** The scan job
  starts on every server (`server/main.go` `schedulerStarts`, `server/scheduler_anomaly_detection.go`)
  and there is no setting that stops it. `anomaly_alerts.enabled` (default off) only controls
  whether each new anomaly is also pushed to project admins and the audit/SIEM pipeline
  ([CONFIGURATION.md](../CONFIGURATION.md), `anomaly_alerts`).
  - You see: anomalies listed by `keyorix anomalies list` and the API although
    `anomaly_alerts.enabled` is off; `Anomaly detection: first pass in ...` in the server log.
  - Data or access: none; the scan reads secret access logs and writes anomaly alert rows
    (`internal/core/anomaly.go`). It is background load you cannot turn off.
  - Workaround: leave `anomaly_alerts.enabled` off to get no pushed alerts; set `schedule` to a
    longer interval to scan less often.
  - Tracked: ADR-039, "Deferred" (making anomaly detection opt-in). Fix trigger: none set.

## Tenancy

- **Tenant isolation is enforced in the application layer only; there is no database-level
  row-level security (RLS) yet.** ADR-103 is Accepted as a design with no implementation: a
  search of `internal/storage` finds no `ROW LEVEL SECURITY` policy, no `app.current_tenant`
  setting and no migrator role (`internal/storage/INVARIANTS.md`, INV-STORAGE-31).
  - You see: nothing; every query is scoped by the application.
  - Data or access: a defect in application scoping is not caught a second time by the
    database.
  - Workaround: one instance per tenant that must be isolated from another.
  - Tracked: ADR-103 (status section). Fix trigger (Andrei, 2026-11-28): a multi-tenant
    deployment model is sold, or an auditor or customer requires a database-level tenancy
    layer.

## Releases and support

- **No support period is declared before v1.0.** Releases before v1.0 are development
  releases: no declared support period and no LTS line. Fixes of every severity land on the
  current minor; only Critical and High are backported to the previous minor
  ([SUPPORT.md](../../SUPPORT.md), [SECURITY.md](../../SECURITY.md#supported-versions-pre-10)).
  - Workaround: for Medium and Low fixes, upgrade to the current minor.
  - Tracked: ADR-067. Fix trigger: v1.0, the first LTS.
