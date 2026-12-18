# Keyorix Audit-Log & Record-Keeping Provisions

This document describes exactly **what Keyorix logs, how, and how it maps onto
the audit-log / record-keeping expectations** of NIS2 and DORA. It is the
companion to the broader [controls statement](./NIS2-DORA-ISO-CONTROLS.md).

> See [`README.md`](./README.md) for the positioning disclaimer. This is an
> informational mapping of shipped capabilities, not a certification or legal
> advice. Article numbers are for orientation; confirm applicability with counsel.

## Why this matters

Both NIS2 (Art. 21(2), in support of incident detection and handling) and DORA
(ICT-activity detection and record-keeping) expect regulated entities to keep
durable, attributable records of who did what to sensitive systems, and to be
able to surface those records during an incident or an audit. Because Keyorix is
self-hosted, **you** own and retain those records — Keyorix's job is to produce
them completely, attributably, and without leaking the secrets they describe.

---

## 1. What is logged

An attributable audit trail of security-relevant events. Successful secret reads
are audited unless the operator sets `storage.database.insecure_audit_skip_reads`,
which is off by default and reported as a posture deviation. Known audit gaps (actions that write no audit event) are
listed in [`known-limitations.md`](../operator/known-limitations.md#keys-and-audit-chain). The table
lists the events written:

| Category | Events |
|---|---|
| Secret lifecycle | create, read, update (with metadata diff), delete |
| Sharing | share create, modify, revoke (incl. group shares) |
| Authentication | login success, login failure, logout, session refresh |
| Authorisation / RBAC | role assigned/removed (user & group), permission assigned/removed to role |
| Membership | each membership state transition (invited → … → active, revoked) |
| Invitations & access requests | invitation sent/accepted/revoked/expired; access request created/approved/rejected/withdrawn |
| Account lifecycle | suspend, reactivate, force-password-reset, credential displayed out-of-band |
| Machine identities | create, activate, suspend, revoke, migrated-from-user |
| Impersonation | `impersonation.start` / `impersonation.end` (with duration + action count) |
| Environment promotion | `environment.clone_started` → `environment.cloned`, `environment.secrets_copy_started` → `environment.secrets_copied` (the started row is written before anything is copied, fail-closed) |
| Bulk exports (recorded before delivery, fail-closed) | `compliance.evidence_exported`, `compliance.evidence_delivery_failed`, `audit.exported` (audit-log CSV), `secret.access_log_exported`; the JSON SIEM pull feed is not audited (ADR-112) |

## 2. What each record contains

Each audit event carries, at minimum:

- **Actor identity** — the acting user or principal.
- **`actor_type`** — `user`, `machine_identity`, or `system`, so machine and
  human activity are distinguishable.
- **Timestamp** — server-side, on every row.
- **Action / event type** and **target** (e.g. secret by id/name, role, project).
- **Outcome** — success/failure (failed authentications are recorded).
- **Delegation attribution** — `impersonated_by` / `acting_as` (resolved to
  human-readable usernames) whenever the action occurred under an impersonation
  session; the `impersonation` flag is set on **every** action in that session.
- **Change diff** — for `secret.updated`, a before/after diff of non-sensitive
  metadata (max_reads, expiration) plus a `{"value":{"changed":true}}` marker.

## 3. The no-leakage guarantee

Audit records reference secrets **by id/name only**. They never contain:

- plaintext secret values,
- passphrases or DEK/KEK key bytes,
- raw authentication tokens (tokens are SHA-256 hashed before use; API keys are
  masked).

This is enforced and regression-tested (leak-assertion tests on the diff path),
so audit logs can be forwarded to a SIEM or shared with auditors without
exposing the secrets they describe.

## 4. How records are accessed, exported, and forwarded

- **Query / filter** — the audit API supports filtering by event type(s), actor,
  project, `actor_type`, time window, and success/failure.
- **Pull export** — cursor-paginated `GET /api/v1/audit/export` for bulk
  retrieval into your own systems.
- **Push (SIEM)** — async, best-effort, bounded-queue connectors for **Splunk
  HEC**, **Datadog**, and a **generic webhook**, wired through a single emission
  funnel so all event families are forwarded consistently. No plaintext is ever
  forwarded (the value diff is a marker only).
- **Live tail** — a server-streaming gRPC `StreamAuditLogs` (when the gRPC
  surface is enabled) tails events after stream open, honouring the same filters.

## 5. Retention

- Audit history is stored in **your** database (a SQLite file when no `storage`
  block is configured, PostgreSQL when `storage.type` is `postgres`). Keyorix
  imposes **no retention cap and no retention paywall** — retain logs for as long
  as your policy requires (record-keeping durable enough for a 12-month retention requirement is a configuration
  of *your* database lifecycle, not a Keyorix limit). Nothing deletes audit
  events on its own: there is no TTL, no scheduled audit purge, and no
  time-window on the audit query path, so events are kept until an administrator
  runs an explicit purge.
- **Explicit purge** — an administrator with the `system.write` permission can
  call `POST /api/v1/admin/jobs/purge-audit-logs` with `{"retention_days": N}`
  (N must be at least 7). It deletes audit events older than N days. It is
  refused while a deployment-wide legal hold is active, it writes a
  `system.audit_purge` event naming the actor, and, in the same transaction,
  it records a signed retention anchor so the hash chain still verifies from
  the first surviving event. The anchor is signed with the audit-checkpoint
  signing key; on an install without encryption configured there is no key, no
  anchor is written, and the chain no longer verifies past the purge (the
  server logs this).
  The opt-in `purge.enabled` scheduler (ADR-032) does not touch audit events.
- **Demonstrate coverage** — `GET /api/v1/audit/retention` reports the total
  event count, the **oldest** and **newest** event, how many days back the trail
  reaches (`coverage_days`), and a `meets_nis2_12_month` flag that is `true` once
  the earliest retained event is at least 12 months old. This turns the
  "we retain everything" statement into a figure an auditor can read directly.
  `retention_policy` is a constant `"unlimited"`: it says Keyorix applies no
  cap, and it does not change after an explicit purge, so read `oldest_event`
  and `coverage_days` for what the trail actually holds. (A young deployment
  reads `meets_nis2_12_month: false` with no retention deficiency — there is
  simply not yet 12 months of history.)
- Standard database backup/restore applies; the [self-hosting
  runbook](../SELF_HOSTING.md) documents it.

---

## DORA-oriented audit-log checklist

A practical checklist a financial entity can walk through with its auditor. Each
row states the expectation and the Keyorix capability that addresses it.
(Article references are for orientation; confirm exact applicability with counsel.)

| # | Expectation | Keyorix capability | Status |
|---|---|---|---|
| 1 | Access to ICT assets is logged with attributable identity | Every event carries actor identity + `actor_type` | ✅ |
| 2 | Privileged / delegated actions are distinguishable | `impersonated_by` / `acting_as` + per-session impersonation flag | ✅ |
| 3 | Authentication events (incl. failures) are recorded | login success/failure, logout, refresh logged | ✅ |
| 4 | Changes to authorisation are recorded | RBAC role/permission/group changes audited (HTTP + gRPC routed through the audited choke point) | ✅ |
| 5 | Cryptographic key operations are recorded | DEK rotation audited; key files in perm checks/audit | ✅ |
| 6 | Records do not expose the protected data | No plaintext/keys/tokens in logs (regression-tested) | ✅ |
| 7 | Records are exportable for examination | Cursor-paginated pull export | ✅ |
| 8 | Records can be forwarded to monitoring/SIEM | Splunk HEC / Datadog / webhook push connectors | ✅ (operator-configured) |
| 9 | Records are retained for the required period | Operator-owned database, no cap, nothing purged unless an administrator runs the explicit purge (§5); coverage is demonstrable via `GET /api/v1/audit/retention` (oldest event + `meets_nis2_12_month`) | ✅ (operator-controlled) |
| 10 | Records support incident detection | Built-in anomaly alerts + filterable/streamable audit query | ✅ |
| 11 | Tamper resistance of records | **SHA-256 hash chain** over every audit event (ADR-029); a modification, deletion, insertion or reordering of a row is detected by `GET /api/v1/audit/verify`, or independently — without trusting the running server — via [`keyorix-server admin verify-audit`](./OFFLINE-AUDIT-VERIFICATION.md), when the actor is a regular user of the product. Against someone who can write to the database itself, detection depends on signed checkpoints (every 24 h by default, so not for events since the last checkpoint) and on an anchor held off the database host (off by default); see the scope note below. Physical WORM/immutable storage remains operator-owned. | ✅ tamper-*evident*, with the limits in the scope note (physical immutability operator-owned) |

> **Scope note (tamper-evidence vs. tamper-proofing):** Keyorix hash-chains the
> audit table (each event binds the previous event's hash — ADR-029), so an
> alteration, deletion, or reordering of a row that is still in the table is
> **detectable** by re-walking the chain (`GET /api/v1/audit/verify`). This is
> tamper-*evidence*, not prevention, and the chain on its own is unkeyed: an
> actor who can write to the database can recompute it. What that actor cannot
> do undetectably depends on what is kept outside the database:
>
> - **Signed checkpoints** (HMAC, key derived from the master key and never
>   stored in the database; on by default when encryption is configured, written
>   every 24 h by default, setting `audit_checkpoints.schedule`) detect a cut or
>   rewrite of the events they cover. They cover only rows up to the last
>   checkpoint: events written **since the last checkpoint** are not protected
>   yet, and the server certifies whatever the table holds at the next one.
> - **An anchor held off the database host** is what catches a database writer
>   who also erases the checkpoints and recomputes the chain, and a restore of
>   the whole database to an older copy. Set `audit.anchor_publication.dir` (off
>   by default) to a directory on another volume that you copy off the host, or
>   keep `admin audit export-checkpoint` files yourself and check them with
>   `verify-audit --anchor` / `--anchor-dir`; `audit.checkpoint_notary` (RFC 3161)
>   adds a third-party timestamp. Without one of these, a database writer who
>   holds no key can still rewrite already-certified history and the verifier
>   reads `VALID`. See [OFFLINE-AUDIT-VERIFICATION.md](./OFFLINE-AUDIT-VERIFICATION.md)
>   and [known limitations](../operator/known-limitations.md).
> - **`machine_identity_id` (and `request_id`) are outside the hash chain by
>   design** (ADR-029): a database writer can change which machine identity an
>   event is attributed to without any verifier noticing, even on an event that
>   a checkpoint or an anchor already covers. The event type, user, project,
>   secret, description, time, diff and `actor_type` are hashed; those two
>   columns are not.
> - **SIEM push** forwards events best effort: the connector keeps a bounded
>   in-memory queue and drops an event, counting it in
>   `keyorix_siem_forwards_total{outcome="dropped"}`, when the queue is full
>   (delivery failures after retries count as `outcome="failed"`). Setting
>   `audit.siem.spool_dir` keeps such events on disk for later delivery. Alert on
>   `keyorix_siem_forwards_total{outcome=~"failed|dropped"}` before relying on a
>   SIEM copy as the off-box record.
>
> Physical write-once-read-many storage remains an operator-owned infrastructure
> choice, outside the application.
