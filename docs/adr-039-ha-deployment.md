# ADR-039: High-availability deployment (multiple API replicas)

**Status:** Accepted
**Date:** 2026-06-12

## Context

Enterprise and on-prem buyers (the ENS/ENISA track) expect to run Keyorix
highly-available: several stateless API replicas behind a load balancer, backed by
an HA PostgreSQL. Most of the server is already replica-safe — sessions and tokens
are DB-backed, the per-replica token/session caches are short-TTL and
stale-tolerant, and the audit hash chain already serializes appends with a
PostgreSQL advisory lock (ADR-029). Two gaps remained:

1. **Encryption keys** were derived from a local passphrase + on-disk salt, which
   each replica would have to reproduce. (Solved by ADR-038: a `file` or `env` KEK
   provider lets every replica read the same externally-managed KEK.)
2. **Background schedulers** (anomaly detection, retention purge, dynamic-secrets
   auto-revoke) ran unconditionally on *every* replica — so N replicas duplicated
   the work: N copies of each anomaly alert, concurrent purge DELETEs, and N
   replicas connecting to the same target databases to revoke the same expired
   leases. None of those three corrupts data (their operations are idempotent), but
   it is wasteful and operationally noisy, and the lease sweep could storm target DBs.
   (Jobs added to the scheduler later are not all idempotent; see "Consequences &
   caveats".)

## Decision

Run each background scheduler on **one replica at a time**, gated by a PostgreSQL
**advisory lock**, and document the supported HA topology.

- **Scheduler singleton lock.** `Storage.WithSchedulerLock(ctx, key, fn)` runs `fn`
  only if this process can take the advisory lock `key`. On PostgreSQL it uses a
  session `pg_try_advisory_lock` on a dedicated pooled connection (released with
  `pg_advisory_unlock` before the connection returns to the pool); if another
  replica holds it, the call returns `ran=false` and the tick is skipped. On
  SQLite (inherently single-instance) `fn` always runs. Each of the three
  schedulers uses a distinct, namespaced key, separate from the audit-chain key.
  This is **per-tick** gating — no long-lived leader, no leader-death handling: if
  the running replica dies, the next replica simply wins the next tick. A holder that
  is alive but loses its lock connection (a pooler, a `pg_terminate_backend`, a database
  failover) is handled: a liveness ping on the lock connection cancels the job's context
  with `ErrAdvisoryLockLost` (`internal/storage/store/advisory_lock_session.go`,
  `internal/config/pinned_lock_watch.go`). Until the ping notices, another replica can take
  the lock and run the same tick; that overlap window is at most one ping interval plus the
  ping timeout, 5 s + 5 s by default ([design/pooler-lock-loss.md](design/pooler-lock-loss.md)).
- **Shared KEK.** For multiple replicas, configure
  `storage.encryption.key_provider` as `file` or `env` (ADR-038) so every replica
  unwraps the same DEK. The default `password` provider also works if every
  replica is given the same `KEYORIX_MASTER_PASSWORD` *and* shares the `kek.salt`
  file — but file/env is the recommended HA path (no shared filesystem needed).
- **DEK epoch (#3337).** Every replica must hold the same DEK. The database records
  which DEK it is encrypted under (`system_metadata["dek.epoch"]`, ADR-010 addendum); a
  replica with another DEK refuses to start, and a DEK rotation fences encrypted writes on
  every replica until it commits. After a rotation, copy the new `dek.key` and
  `keyset.manifest.json` (and `kek.salt` with the password provider) to every replica
  that does not share the key volume before starting it.
- **PostgreSQL is required for HA.** SQLite is a single-file, single-process store;
  it is supported only for single-instance / development. HA = PostgreSQL (itself
  made HA by the operator: managed Postgres, Patroni, or similar).

## Topology

```
        ┌─ load balancer ─┐
        │        │        │
     replica  replica  replica     (stateless API; identical config)
        └────────┼────────┘
            HA PostgreSQL           (sessions, secrets, audit chain, lock)
                 │
         external KEK source        (KMS / CSI / sealed secret → file or env provider)
```

All replicas are interchangeable. One holds each scheduler's advisory lock at any
moment and does the periodic work; the rest serve API traffic and skip the job.

## Consequences & caveats

- **Per-replica state that is acceptable**: the 30-second token/session caches and
  the negative-auth cache are process-local but short-lived and stale-tolerant —
  eventual consistency within the TTL is fine for session tokens (which are
  revocable and DB-authoritative).
- **Login rate limiting is per-replica** (an in-memory sliding window). Across N
  replicas an attacker could get up to N× the per-replica budget by spreading
  attempts. For HA, enforce login/auth rate limits at the **load balancer / API
  gateway / WAF**, or treat the per-replica limit as a backstop. Documented, not
  yet centralized.
- **Scheduler jobs that run twice.** The gating is an efficiency/cleanliness
  improvement, not a correctness guarantee: in the lock-loss overlap window (one ping
  interval plus the ping timeout, 5 s + 5 s by default), two replicas can run the same tick. Most jobs are idempotent or only
  repeat output (status checks on revoke, cutoffs on purge, unique indexes on reminders).
  Two are not, and the behaviour is kept as it is (decided 2026-12-25):
  - **auto-rotation with a backend** (password-set backends such as PostgreSQL, MySQL,
    Redis, MongoDB, and key-minting backends such as AWS IAM, GCP, Azure): both runs change
    the credential upstream and both store a value. The serialisation per (backend, ref) is
    in-process only (`rotationBackendLocks`, `internal/core/service.go`), so Keyorix can end
    up holding a credential that is not the one upstream. It stays out of step until the
    next rotation of that secret.
  - **recertification with `auto_open`**: the check for an open campaign and its creation
    are not atomic and no unique index covers open campaigns, so one project can get two
    open campaigns. This is duplicate review work; no access changes.

  The per-job audit and the reasons for leaving both as they are, are in
  [design/pooler-lock-loss.md](design/pooler-lock-loss.md) ("Scheduler jobs", "Left as it
  is").
- **Rolling upgrades and the schema epoch.** [ADR-101](adr-101-schema-epoch-compatibility-floor.md)
  is implemented: a binary below the recorded compatibility floor refuses to start, and an
  epoch bump that leaves the floor alone keeps older replicas starting. The floor is checked
  at start only; a replica that is already running does not re-check it. When a release
  raises the floor, the old replicas must be stopped before the first new one starts
  (scale to zero); the upgrade note of that release says so (floor 15:
  `docs/upgrading.d/audit-hash-version-3.md`; floor 16:
  `docs/upgrading.d/audit-restart-rolling-update.md`; reasons in the comments above
  `minCompatibleSchemaEpoch`, `internal/storage/factory_schema_epoch.go`). The bundled Helm
  chart renders `server.replicas > 1` with a `RollingUpdate` strategy (`maxUnavailable: 1`,
  `maxSurge: 1`, `deploy/helm/keyorix/templates/server-deployment.yaml`), which does not
  stop old replicas first; for a floor-raising release follow the upgrade note.

## Verification

`WithSchedulerLock` runs the job and propagates its result on SQLite (the
single-instance path), and is re-entrant there. The PostgreSQL advisory-lock
semantics (`pg_try_advisory_lock` / `pg_advisory_unlock`) are the same primitive
already relied on by the audit chain (ADR-029). `make build` + full suite + `go
vet` green.

## Deferred

Centralized (Redis/DB-backed) login rate limiting across replicas; making anomaly
detection opt-in; a config-time warning when the `password` KEK provider is used
without a shared salt.

No longer deferred: multi-replica integration tests against a live PostgreSQL exist, with
two or more independent connections per test (for example
`TestConcurrency_WithSchedulerLock_MultiInstancePostgres_ExactlyOneRunsAtOnce` and
`TestWithSchedulerLock_TransactionPooling_KilledLockBackendIsReported` in
`internal/storage/store`, `TestKEKEpoch_StaleReplicaRefusedAfterRotateKEK_Postgres` in
`server`).

## Pending amendment from ADR-122 (Proposed)

Not in force; the text above is unchanged. [ADR-122](adr-122-read-only-site-replica.md) proposes
that a read-only site replica is not an HA replica and can never be promoted to a writer, and
that its change-feed numbering is serialised across centre replicas sharing one PostgreSQL.
Applied only if ADR-122 is accepted.
