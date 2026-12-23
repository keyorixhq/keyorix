# Concurrent fuzz harnesses: race-detector inventory

ORACLE-RACE-ARITH-1, items 1 and 2. This lists the fuzz harnesses where the Go
race detector is a useful extra oracle, says why each is concurrent, whether it
already runs under `-race` somewhere, how much slower it gets, and what a seed
replay under `-race` showed.

## How the list was decided

The root module has 465 `Fuzz*` functions and the `cli`, `migrate`, `operator` and
`fuzzkit` modules 40 more. Each one was classified from its source, with no
execution:

1. **Per-harness signals** (parsed with `go/ast`): `go` statements, channel types
   and sends, `sync` / `atomic` / `errgroup` use, `synctest`, timers and tickers,
   in-process servers (`httptest.NewServer`, `net.Listen`), `t.Parallel`.
2. **Dependency reach** (`go list -deps`, in-module imports only): the packages the
   harness's package imports, transitively, that contain a `go` statement in
   non-test code.
3. **Name list**: a case-insensitive match on the harness name for `concurr`,
   `race`, `pool`, `cache`, `coalesc`, `schedul`, `linearizab`, `parallel`,
   `limiter`, `budget`, `lock`, `worker`, `queue`, `batch`, `async` and similar.

Tiers: **T1** the harness body itself starts goroutines, uses channels, runs a
server or runs parallel subtests; **T2** only the name matches; **T3** only the
file (helpers) uses `sync` or `atomic`; **T4** none of these. Counts for the root
module: T1 88, T2 9, T3 44, T4 324 (465 harnesses). Of the 40 in the other
modules, 5 are T1 (`cli` 4, `migrate` 1) and 3 are T3.

The run set is T1 and T2 plus the T3 harnesses that start real servers or storage
(the helper signal alone is weak), 102 targets in all; it is the `TARGETS` list in
`scripts/fuzz/race-seeds.sh` (`--list` prints it, `--check` verifies every name
still exists). Limits: helper reach is approximated at file level, so a T4
harness that calls a concurrent helper in another file is missed; a T1 harness
whose goroutines only run a trivial loop is included anyway.

## Already under -race today

- `ci.yml` runs the test-suite matrix with `go test -race` on `merge_group`,
  `push`, `workflow_dispatch` and a PR labelled `ci:full`. Plain PR pushes run the
  quick tier, which is not `-race`. A guard pins every package to a leg, so every
  harness's **seed corpus** (a fuzz function with no `-fuzz` runs its seeds as a
  unit test) runs under `-race` there, except where noted below.
- `pg-race-tests.yml` is deliberately not `-race`. Harnesses gated on a Postgres
  DSN skip without one, so their `-race` coverage depends on the leg's database.
- A few packages carry `!race` build-tag files (`internal/libconformance`,
  `internal/rotation`, `internal/verifierflip`, `server/http/handlers`,
  `internal/fuzzutil/resguard`); they turn off specific resource or timing
  checks under `-race`, not whole harnesses.
- `scripts/fuzzing/race-pass.sh` runs real fuzzing under `-race`, for
  `FuzzRFC3161Anchor` only. The `sc1` chunk
  ([sc1-pool-schedule-race.md](sc1-pool-schedule-race.md)) covers the pool and
  schedule harnesses.
- The nightly and server fuzz campaigns (`scripts/fuzzing/targets.conf`) run
  **without** `-race`, apart from the few targets whose `.conf` says so
  (`FuzzReloaderConcurrentLoad`, the three pool linearizability targets).

So the gap is not seed replay (CI covers it) but **mutation under `-race`**:
the fuzzer's generated inputs, millions per hour, almost never run with the
detector. `scripts/fuzz/race-seeds.sh --fuzz` closes that for a chosen set.

## Slowdown classes

No timings are recorded here. The class comes from how the seed replay behaved
under `-race` on one laptop-class machine:

- **fast**: replay finished within about 10 s;
- **medium**: 10 to 60 s;
- **slow**: did not finish inside the 60 s cap, or tripped a time/memory budget.

The race detector typically multiplies CPU by several times and memory by a few
times (see the Go documentation, "Data Race Detector"); `fuzzutil.Guard` scales
its budgets under `-race`, but harnesses with their own budget can still trip.

## Seed replay results

Command: `scripts/fuzz/race-seeds.sh` (builds each package once with `-race`,
then `-test.run '^Fuzz...$' -test.count=1`, no `-fuzz`, 60 s cap per target).
102 targets:

| Result | Targets |
|---|---|
| PASS | 91 |
| SKIP (needs a database or an external service) | 6 |
| TIMEOUT (60 s cap reached, no race report) | 4 |
| FAIL (no race report, see below) | 1 |
| **RACE (race detector report)** | **0** |

- SKIP: `FuzzPgxPoolLinearizable`, `FuzzTaintVaultRef`, `FuzzCorePGCanaryLeak`,
  `FuzzCrossReplicaOps`, `FuzzTaintMySQLServerInfile`, `FuzzProcessCrashRecoveryPG`.
  They need Postgres, MySQL or Vault. Not covered by this run.
- TIMEOUT: `FuzzFaultInjectedOperations`, `FuzzKEKRotationCrashConsistency`,
  `FuzzProcessCrashRecovery` (`internal/encryption`) and `FuzzAuthCacheDifferential`
  (`server/middleware`). Slow under `-race`, not a finding; they need a longer
  cap on a server.
- FAIL: `FuzzAuthzDiff` (`server/authzdiff`). The log has no race report. A
  resource-budget guard (`RESGUARD ... over budget`, allocation 1.4x the budget)
  fails the seed under `-race`. The harness is slower and larger under the
  detector, so the budget, not the code, is what trips.

## Recommended server-run flags

```
scripts/fuzz/race-seeds.sh --fuzz --fuzztime 10m --cap 900 --out /var/tmp/race-fuzz
```

which runs, per target, `go test -race -run='^$' -fuzz='^Target$' -parallel=2
-fuzztime=10m`. `-parallel 2` because each `-race` worker costs several times the
memory of a plain one; use `GOMAXPROCS` to match the cores given. Skip the 4
TIMEOUT targets and the FAIL one at first (`--only` takes a list), or give them a
longer `--cap`. CPU-hours for one pass: targets x fuzztime x 2 workers, so 102
targets at 10 minutes is 17 hours of wall time at one target at a time and
17 x 2 = 34 CPU-hours (more with fuzzing's coordinator process).

## Per-harness table

Tier is from the signals above; "Why concurrent" names the strongest signal.

### `./fuzz/thirdparty/aws`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzKMS` | T1 | starts goroutines | fast | PASS |
| `FuzzSTS` | T1 | starts goroutines | fast | PASS |
| `FuzzSecretsManager` | T1 | starts goroutines | fast | PASS |

### `./fuzz/thirdparty/awskms`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzKMSResponse` | T1 | in-process server/listener | fast | PASS |

### `./fuzz/thirdparty/awss3`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzS3PutObjectResponse` | T1 | in-process server/listener | fast | PASS |

### `./fuzz/thirdparty/azure`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzAzureGetSecret` | T1 | starts goroutines | fast | PASS |

### `./fuzz/thirdparty/azurekeys`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzAzureKeysResponse` | T1 | in-process server/listener | fast | PASS |

### `./fuzz/thirdparty/burnttoml`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzBurntTOML` | T1 | starts goroutines | fast | PASS |

### `./fuzz/thirdparty/gcpkms`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzGCPKMSResponse` | T1 | starts goroutines, in-process server/listener | fast | PASS |

### `./fuzz/thirdparty/goi18n`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzGoI18nParseMessageFile` | T1 | starts goroutines | fast | PASS |

### `./fuzz/thirdparty/gopsutil`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzGopsutilProc` | T1 | starts goroutines | fast | PASS |

### `./fuzz/thirdparty/gotpm`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzGoTPMUnmarshal` | T1 | starts goroutines | fast | PASS |

### `./fuzz/thirdparty/kinopenapi`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzOpenAPILoaderNoExternalRead` | T1 | in-process server/listener | fast | PASS |

### `./fuzz/thirdparty/mongodb`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzMongoReply` | T1 | starts goroutines, in-process server/listener | fast | PASS |

### `./fuzz/thirdparty/mysql`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzMySQLHandshake` | T1 | starts goroutines, in-process server/listener | fast | PASS |
| `FuzzMySQLLocalInfile` | T1 | in-process server/listener | fast | PASS |
| `FuzzMySQLMessageLevel` | T1 | in-process server/listener | fast | PASS |
| `FuzzMySQLPreparedResponse` | T1 | starts goroutines, in-process server/listener | fast | PASS |
| `FuzzMySQLQueryResponse` | T1 | starts goroutines, in-process server/listener | fast | PASS |
| `FuzzMySQLResponseMixing` | T1 | in-process server/listener | fast | PASS |

### `./fuzz/thirdparty/oapiruntime`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzOapiRuntimeDate` | T1 | starts goroutines | fast | PASS |
| `FuzzOapiRuntimeDuration` | T1 | starts goroutines | fast | PASS |
| `FuzzOapiRuntimeEmail` | T1 | starts goroutines | fast | PASS |
| `FuzzOapiRuntimeFile` | T1 | starts goroutines | fast | PASS |

### `./fuzz/thirdparty/oauth2sso`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzOAuth2HostileTokenEndpoint` | T1 | in-process server/listener | fast | PASS |

### `./fuzz/thirdparty/pgx`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzPgxCopyResponse` | T1 | starts goroutines, in-process server/listener | fast | PASS |
| `FuzzPgxExtendedResponse` | T1 | starts goroutines, in-process server/listener | fast | PASS |
| `FuzzPgxHandshake` | T1 | starts goroutines, in-process server/listener | fast | PASS |
| `FuzzPgxMessageLevel` | T1 | in-process server/listener | fast | PASS |
| `FuzzPgxResponseMixing` | T1 | in-process server/listener | fast | PASS |
| `FuzzPgxSSLNegotiation` | T1 | starts goroutines, in-process server/listener | fast | PASS |
| `FuzzPgxSimpleQueryResponse` | T1 | starts goroutines, in-process server/listener | fast | PASS |

### `./fuzz/thirdparty/pools`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzGormTxnLinearizable` | T1 | starts goroutines | fast | PASS |
| `FuzzPgxPoolLinearizable` | T1 | starts goroutines | n/a | SKIP |
| `FuzzSQLitePoolLinearizable` | T1 | starts goroutines | fast | PASS |

### `./fuzz/thirdparty/redis`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzRESP3BulkDeclared` | T1 | in-process server/listener | fast | PASS |
| `FuzzRedisHandshake` | T1 | starts goroutines, in-process server/listener | fast | PASS |
| `FuzzRedisReply` | T1 | starts goroutines, in-process server/listener | fast | PASS |

### `./fuzz/thirdparty/smtp`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzSMTPDialogue` | T1 | in-process server/listener, channels | fast | PASS |

### `./fuzz/thirdparty/spf13pflag`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzPflagParse` | T1 | starts goroutines | fast | PASS |

### `./internal/acmecert`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzACMECacheDeleteHostile` | T1 | starts goroutines | fast | PASS |

### `./internal/audit/siem`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzSIEMEventJSONForging` | T1 | channels | fast | PASS |
| `FuzzSIEMForwarderHostileEndpoint` | T1 | in-process server/listener | fast | PASS |

### `./internal/auditverify`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzAuditChainOpSequence` | T1 | starts goroutines | fast | PASS |

### `./internal/connect`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzAWSSMConnectorResponse` | T1 | in-process server/listener | fast | PASS |
| `FuzzAzureKVConnectorResponse` | T1 | in-process server/listener | fast | PASS |
| `FuzzGCPSMConnectorResponse` | T1 | starts goroutines, in-process server/listener | fast | PASS |
| `FuzzTaintVaultRef` | T1 | in-process server/listener | n/a | SKIP |
| `FuzzVaultConnectorResponse` | T1 | in-process server/listener | fast | PASS |

### `./internal/core`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzAuthBudgetLedger` | T2 | locks/shared state in the file | fast | PASS |
| `FuzzAuthFallbackLimiterBounded` | T2 | name match; dependency starts goroutines | fast | PASS |
| `FuzzClockJumpNeverAuthorizesExpired` | T2 | name match; dependency starts goroutines | medium | PASS |
| `FuzzCompleteSAMLFirstFederationClaimRace` | T1 | starts goroutines | fast | PASS |
| `FuzzCompleteSSOProvisionAndLinking` | T1 | in-process server/listener | fast | PASS |
| `FuzzCompleteSSOTokenEndpoint` | T1 | in-process server/listener | fast | PASS |
| `FuzzCorePGCanaryLeak` | T1 | starts goroutines | n/a | SKIP |
| `FuzzCrossReplicaOps` | T1 | starts goroutines | n/a | SKIP |
| `FuzzEnforceScheduleDST` | T1 | parallel subtests | fast | PASS |
| `FuzzFakeClockExtremes` | T1 | parallel subtests | medium | PASS |
| `FuzzLastUsedCoalescerSchedule` | T1 | virtual-time bubble | fast | PASS |
| `FuzzLoginLockoutModel` | T2 | locks/shared state in the file | fast | PASS |
| `FuzzScheduleInterleavings` | T1 | starts goroutines | fast | PASS |

### `./internal/dynamic`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzTaintMySQLServerInfile` | T1 | starts goroutines, in-process server/listener | n/a | SKIP |

### `./internal/encryption`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzDEKRewrapCrashConsistency` | T1 | starts goroutines | fast | PASS |
| `FuzzDEKSweepCrashConsistency` | T1 | starts goroutines | medium | PASS |
| `FuzzFaultInjectedOperations` | T1 | starts goroutines | slow | TIMEOUT |
| `FuzzKEKRotationCrashConsistency` | T1 | starts goroutines | slow | TIMEOUT |
| `FuzzProcessCrashRecovery` | T1 | parallel subtests | slow | TIMEOUT |
| `FuzzProcessCrashRecoveryPG` | T1 | parallel subtests | n/a | SKIP |

### `./internal/fuzzutil/canary`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzCLIArgsCanaryLeak` | T1 | in-process server/listener | fast | PASS |

### `./internal/k8ssync`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzDoWithBackoffSchedule` | T2 | locks/shared state in the file | fast | PASS |
| `FuzzK8sSyncFetcherResource` | T1 | in-process server/listener | fast | PASS |
| `FuzzKeyorixFetcherHostileServer` | T1 | timers | fast | PASS |

### `./internal/netutil`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzMySQLScannerChunking` | T1 | starts goroutines | fast | PASS |
| `FuzzRESPScannerChunking` | T1 | starts goroutines | fast | PASS |

### `./internal/notary`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzRFC3161Anchor` | T1 | in-process server/listener | fast | PASS |
| `FuzzVerifyReceipt` | T1 | in-process server/listener | fast | PASS |

### `./internal/oidcverify`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzJWKSCacheHostileRefetch` | T2 | name match; dependency starts goroutines | fast | PASS |
| `FuzzOIDCExpirySchedule` | T2 | locks/shared state in the file | fast | PASS |

### `./internal/tlsreload`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzReloaderConcurrentLoad` | T1 | starts goroutines, in-process server/listener | fast | PASS |

### `./server`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzDiscoverOIDCHostile` | T1 | in-process server/listener | fast | PASS |
| `FuzzHTTP2AbusiveFrames` | T1 | starts goroutines, in-process server/listener | fast | PASS |
| `FuzzLicenseGateFile` | T1 | starts goroutines | fast | PASS |
| `FuzzTLSHandshakeHostileClientHello` | T1 | starts goroutines, in-process server/listener | fast | PASS |

### `./server/authzdiff`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzAuthzDiff` | T1 | parallel subtests | slow | FAIL |

### `./server/faultops`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzIOFaultOperations` | T1 | starts goroutines | medium | PASS |

### `./server/grpc`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzGRPCProtoreflectInvariants` | T1 | starts goroutines, in-process server/listener | medium | PASS |

### `./server/http`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzConcurrentOpsLinearizable` | T1 | starts goroutines | fast | PASS |
| `FuzzConnectRefScopingGRPC` | T1 | starts goroutines, in-process server/listener | fast | PASS |
| `FuzzGRPCRESTSecretReadAuthzParity` | T1 | starts goroutines, in-process server/listener | fast | PASS |
| `FuzzMultiTenantIsolationGRPC` | T1 | starts goroutines, in-process server/listener | fast | PASS |

### `./server/http/handlers`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzFederatedLoginHandlers` | T1 | in-process server/listener | fast | PASS |
| `FuzzLoginThrottleConcurrency` | T2 | name match; dependency starts goroutines | fast | PASS |

### `./server/middleware`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzAuthCacheDifferential` | T2 | atomics/shared counters in the file | slow | TIMEOUT |

### `./server/wirefuzz`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzWireGRPCFraming` | T1 | starts goroutines | medium | PASS |
| `FuzzWireHTTP1` | T1 | starts goroutines | medium | PASS |
| `FuzzWireHTTP2` | T1 | starts goroutines | medium | PASS |
| `FuzzWireHTTP2TLS` | T1 | starts goroutines, in-process server/listener | medium | PASS |

### `cli:./cmd`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzCLIHostileServer` | T1 | in-process server/listener | fast | PASS |
| `FuzzLicenseInstallPath` | T1 | starts goroutines | fast | PASS |
| `FuzzMachineTokenHostileServer` | T1 | starts goroutines | fast | PASS |
| `FuzzScopeFlagAliases` | T1 | starts goroutines | fast | PASS |

### `migrate:./internal/healthscan`

| Harness | Tier | Why concurrent | Slowdown | Seed replay under -race |
|---|---|---|---|---|
| `FuzzParsePolicyHCL` | T1 | starts goroutines | fast | PASS |
