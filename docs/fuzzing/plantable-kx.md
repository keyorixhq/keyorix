# Plantable kx fuzz targets: what the nightly oracle health covers, and what it cannot

Scope: the hostile / stateful / multi-process `kx` fuzz targets that the oracle-health
suite (`scripts/fuzzing/oracle-health/entries.d`, runbook `docs/fuzzing/oracle-health-nightly.md`)
could not plant a defect for. An entry is *plantable with a small entry* when a single-line
patch to product code exists that violates a stated invariant and that the harness's own
committed seeds (deterministic replay, no fuzzing time) must kill, with the control green.
The per-target coverage table itself is derived, not kept: `ORACLE_HEALTH_COVERAGE_UPDATE=1 go test ./scripts/ci -run TestOracleHealthCoverageDoc`.

All kill results below were measured on tree `e0fe451cd` (pve01, `oracle-health.sh --only <id>`,
control PASS, planted DETECTED). Seconds are runner wall time including two builds.

## Table

| target | before | why not plantable before | now | entries (marker) |
|---|---|---|---|---|
| `FuzzKeyLifecycleProcess` | entry | - | entry, re-verified 59 s | `keylifecycle-process-lock-not-exclusive` |
| `FuzzConcurrentOpsLinearizable` | entry | - | entry, re-verified 57 s | `linearizable-version-number-skips` |
| `FuzzSoakOperationSequence` | entry | - | entry, re-verified 47 s | `soak-rotate-goroutine-leak` |
| `FuzzCanaryRouteSweep` | entry | - | entry, re-verified 55 s | `canary-sweep-create-error-echo` |
| `FuzzUpgradeMigration` | entry | - | entry, re-verified 90 s | `upgrade-migration-role-delete-orphans` |
| `FuzzStorageIfaceMetamorphicSQLite` | entry | - | entry, re-verified 35 s | `storage-iface-delete-environment-noop` |
| `FuzzScheduleInterleavings` | none | unlisted ("missing"): in-code seeds, SQLite, in-process goroutines; nothing prevented an entry | **4 entries** | `si-pat-revoke-noop` (ORACLE1) 89 s, `si-secret-delete-noop` (ORACLE1) 90 s, `si-role-revoke-noop` (ORACLE1) 89 s, `si-pat-revoke-audit-dropped` (ORACLE3) 90 s |
| `FuzzLastUsedCoalescerSchedule` | none | virtual time (`testing/synctest`), no server | **1 entry**, 2 plants stay open (see Oracle gaps) | `lu-stop-not-latched` ("after Stop returned") 86 s |
| `FuzzRevokeOracleSequence` | none | virtual time, real router, SQLite | **1 entry**, 1 plant redundant (see below) | `rv-sessions-not-deleted` ("accepted on core path, want refusal (revoke sessions") 58 s |
| `FuzzKeyLifecycleCrashKeyLeak` | none | needs child processes (SIGKILL at write seams); runs in about 20 s on this host | **1 entry** | `kl-bmk-written-to-cwd` ("K1 PLAINTEXT KEY MATERIAL on disk") 66 s |
| `FuzzProcessCrashRecovery` | none | needs child processes, about 40 s per run | **not plantable with a small entry** | none, see below |
| `FuzzUpgradeMigrationPostgres` | none (heavy) | needs PostgreSQL (`KEYORIX_TEST_PG_DSN`) | unchanged, no DSN on this host so no both-directions proof possible | none |
| `FuzzCrossReplicaInvariants`, `FuzzCrossReplicaOps` | none (heavy) | needs two independent PG connections | unchanged | none |
| `FuzzStorageIfaceDifferential`, `FuzzStorageBackendDifferentialV2` | listed "missing" | lockstep SQLite vs PostgreSQL, skip without a DSN: the "missing" label was wrong | reclassified `heavy` (reason rows added) | none |
| `FuzzMP1MultiProc`, `FuzzMP1UniqueCreate`, `FuzzPGFaultCommit`, `FuzzCrossDialect` | none (heavy) | multi-process PG cluster / real server | unchanged | none |

An entry for a PG-gated target was deliberately not written: it could not be run in both
directions here, and a plant nobody has watched fail is not a guard.

## What the new entries do NOT verify

- `si-*`: in-process interleavings on SQLite only (pool of one connection), so no database-level write concurrency and no cross-replica locks. The plants are single-threaded-visible (a revoke that does nothing); they show that oracles 1 and 3 fire, not that a real race is found. The auth-cache eviction is not exercised at all (no invalidator is wired in this harness; the plant `si-pat-revoke-no-evict`, removing the eviction after a PAT revoke, stays green and is an equivalent mutant here).
- `lu-stop-not-latched`: the Stop latch only. Virtual time; a green run says nothing about real timers or the real store.
- `rv-sessions-not-deleted`: session deletion on the core path. It says nothing about cache eviction (see the redundant layer below).
- `kl-bmk-written-to-cwd`: a raw copy of a KEK-derived key in a file under the install tree or the backup. The scan is byte for byte: a hex or otherwise encoded copy is not looked for. SIGKILL leaves the page cache to the kernel, so fsync and power loss are not modelled.

## Oracle gaps and non-entries found while planting

None of these is a defect in a product; each is a statement about what a harness does or does not see.

| id | harness | plant | result | class |
|---|---|---|---|---|
| G1 | `FuzzLastUsedCoalescerSchedule` | `record`: pending cap `>=` to `>` (the map can reach cap+1) | seeds: **not killed**. Plain fuzzing (`-fuzztime 120s`, 2 workers) kills it after 7 s, so the oracle is sound and the committed seeds do not reach it | HARDENING (seed gap): a seed that fills the cap while the store is failing would make it entry-grade. Not an entry (a generated input would have to be committed as bytes, which this session did not do) |
| G2 | `FuzzLastUsedCoalescerSchedule` | `armTimerLocked`: delay `interval` to `4*interval` | seeds not killed; **not killed in 120 s / 195k execs** either | CANDIDATE (oracle gap): the staleness oracle (stamp in the store by `t + 2*interval` once healthy for two minutes) should see a 120 s timer. Not minimised, not triaged beyond this; may need a longer schedule than `luMaxSteps` allows |
| G3 | `FuzzRevokeOracleSequence` | `RevokeUserSessions`: skip the auth-cache eviction | seeds not killed; not killed by 90 s fuzzing (1013 execs) | ARTIFACT / redundant layer: a cache hit re-reads the session (`INV-MW-cache-hit-recheck-fails-closed`, `INV-MW-session-cache-hit-one-statement`), so the plant is not a violation. Not an entry |
| G4 | `FuzzProcessCrashRecovery` | `SweepAllTables`: skip the `secret_versions` sweep | failed, **but not by an I1-I5 oracle**: the product's own pre-commit verification refuses the rotation and the harness fails in its calibration step ("calibrate rotate-dek: exit 1") | ARTIFACT: the plant is caught by a different layer, the oracle is untested by it. A plant that has to get past the pre-commit verification is not a one-line plant. Stays unplantable (small entry) |
| G5 | `FuzzKeyLifecycleCrashKeyLeak` | `DeriveBackupManifestKey`: key id carries `string(key)` or the hex of the key | seeds not killed | EXPECTED-DIFFERENCE / unverified premise: the oracle is byte-for-byte; whether a key id reaches disk raw (it is serialised, so likely not) was not traced. No claim made. The entry uses a plant that writes the raw key to a file instead |
| G6 | `FuzzScheduleInterleavings` | `RevokeOwnPAT`: skip the auth-cache eviction | seeds not killed | ARTIFACT (harness wires no cache invalidator, `ValidatePATToken` itself reads storage): the oracle cannot see this class, by construction |

## Targets that stay without an entry

| target | reason |
|---|---|
| `FuzzProcessCrashRecovery` | child processes work (40 s), but every single-line plant tried is stopped by the product's pre-commit verification before an I1-I5 oracle runs (G4). Needs a purpose-built plant that gets past it. |
| `FuzzUpgradeMigrationPostgres`, `FuzzCrossReplicaInvariants`, `FuzzCrossReplicaOps`, `FuzzStorageIfaceDifferential`, `FuzzStorageBackendDifferentialV2`, `FuzzMP1MultiProc`, `FuzzMP1UniqueCreate`, `FuzzPGFaultCommit`, `FuzzCrossDialect` | need a PostgreSQL server (and, for MP1 / CrossReplica, several processes or connections). They skip without `KEYORIX_TEST_PG_DSN`; no DSN existed in this session, so no plant could be run unpatched-green and patched-red. Plantable in principle with `NEEDS=pg` once someone with a DSN proves both directions; the nightly has a PG role. |
| other `missing` rows (about 100, e.g. the SAML, WebAuthn, wire and rotation hostile-server targets) | outside the row this document covers; each is `missing`, nothing prevents an entry, none was attempted. |

## Not done in this change

- Seven existing plants no longer apply on `e0fe451cd` (`check-patches.sh`): `cli-cred-save-mode-wide`, `config-memory-path-rebased`, `ex1-absent-404-for-all`, `ex1-absent-text-differs`, `http-mti-notfound-for-all`, `k8ssync-onsuspend-unchecked`, `lv-grace-doubled`. The nightly reports them as `PLANT-STALE` until they are re-cut. Pre-existing; not touched here. TODO-ISSUE.
