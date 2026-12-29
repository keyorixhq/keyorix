# Arithmetic oracle (ARITH-1)

Where the code converts, multiplies or adds a length, count, offset, duration
or limit, and what checks that arithmetic. Companion to
[oracle-arith-triage.md](oracle-arith-triage.md), which covers the first
harness (the pqwrap envelope length field).

## The helper

`internal/fuzzutil/arithcheck` recomputes an operation with `math/big`, where
nothing wraps, and reports when the code under test disagrees:

| Call | Requires |
| --- | --- |
| `MulCheck` / `MulViolation` | the result is exactly `a*b` |
| `AddCheck` / `AddViolation` | the result is exactly `a+b` |
| `NarrowCheck` / `NarrowViolation` | a conversion kept the value (no truncation, no sign flip) |
| `MulFits`, `AddFits`, `Fits[T]` | the exact result is representable in `T` (decide accept versus refuse) |
| `Values[T]`, `Boundaries` | the seed table: 0, 1, -1, the 8/16/32/64-bit edges and their neighbours, `1<<31`, `1<<32`, `MaxUint32±1`, `MaxInt64±1` |

An oracle takes the function under test as a parameter, so a unit test can run
the same oracle against a planted variant.

## How the inventory was built

1. `gosec -nosec -include=G115` over the whole module (generated code and
   `testdata` excluded). The `-nosec` flag matters: 490 conversions carry a
   `#nosec G115` annotation, so a default run reports almost nothing. With the
   annotations ignored there are 44 sites outside `_test.go` files.
2. `rg` for the arithmetic gosec cannot see: `time.Duration(x) * unit`,
   `(page-1)*pageSize`, and `io.LimitReader(r, n+1)`.
3. `make([]T, n)` has about 470 hits, too many to classify by hand. They were
   not enumerated; this inventory does not claim coverage of them.

The G115 report lists conversions, not defects. Most are bounded by an earlier
check or by the type of the operand.

## Inventory: G115 conversions in production code

| Site | Conversion | Bound | Harness |
| --- | --- | --- | --- |
| `internal/pqwrap/pqwrap.go:349` | `int -> uint16` (sealed length) | `Marshal` checks `sealedLenOK` first | `FuzzEnvelopeLengthFieldArithmetic` (ORACLE-RACE-ARITH-1) |
| `internal/pqwrap/keyset.go:380` | `int -> byte` (recipient count) | callers check `1+MaxRecipients` | none |
| `internal/pqwrap/keyset.go:385` | `int -> uint16` (slot body length) | fixed slot sizes | none |
| `internal/storage/store/local_named_lock.go:168` | `uint64 -> int64` | advisory-lock key, reinterpretation | none (not a range) |
| `internal/storage/store/local_named_lock_tx.go:31-32` | `int64 -> uint64`, `uint64 -> int32` | key halves, truncation intended | none (not a range) |
| `internal/backupfmt/preflight.go:34` | `uint64 -> int64`, then `Bavail*Bsize` | filesystem block counts from `statfs` | `FuzzCheckFreeSpaceMonotonic` covers the caller, not this product |
| `internal/auditverify/sqlite_wal_copy.go:160` | `uint64 -> int64`, saturating product | divides before multiplying | none |
| `server/admin/restore.go:1023-1024` | `uint -> int64` (audit row ID) | auto-increment primary key | none |
| `server/grpc/services/system_service.go:121` | `int -> uint32` (goroutine count) | process-local | none |
| `internal/storage/postgres_open.go:118` | `int -> int32` (pool size) | validated to `MaxNativeReadPoolMax` | none |

The remaining 34 sites are in tools, scripts, test-support packages and the
fuzz kit (`fuzzkit/stdkit`, `tools/oraclehealth`, `scripts/*`,
`internal/fuzzutil/hostile`, `migrate/internal/hostile`,
`internal/testutil/schedfuzz`, `internal/dynamic/dynamictest`,
`cli/internal/sigverify/sigtest`, `internal/fuzzutil/egressref`); none take a
value from a request, a file under attack or a peer.

## Inventory: arithmetic gosec does not report

### Durations and TTLs

| Site | Operand source | Bound | Harness |
| --- | --- | --- | --- |
| `internal/core/dynamic_secrets.go:1082-1087` (`dynamicTTL`) | HTTP/gRPC `ttl_seconds`, config TTLs | override ceiling `maxDynamicTTLSeconds`; config values bounded at create | `FuzzDynamicTTLArithmetic` (this PR) |
| `internal/core/dynamic_secrets.go:1159` (`RenewLease` hard cap) | stored `MaxTTLSeconds` | bounded at create | none (needs storage) |
| `internal/k8ssync/backoff.go:33` | `Retry-After` header of a remote API | `ParseUint(v, 10, 32)`, so at most 4.3e9 s, which fits a `Duration` | none (bounded by the parse width) |
| `internal/dynamic/gcp.go:85` | config `LifetimeSeconds` | none in this function | none |
| `server/wire_oidc_federation.go:23` | config `MaxTokenAgeSeconds` | none in this function | none |
| `internal/core/classification_gate.go:79`, `anomaly_config.go:66`, `alert_escalation.go:147` | config minutes/hours | none in the function | none |
| `internal/storage/factory_pool.go:97`, `factory_postgres.go:240`, `postgres_open.go:121`, `sqlite_write_gate.go:43` | config minutes/millis | none in the function | none |
| `cli/cmd/license.go:179` | CLI argument | none | none |

Config-sourced rows are operator input, not request input.

### Pagination and offsets

| Site | Operand source | Harness |
| --- | --- | --- |
| `internal/core/secret_readable_listing.go:393` (`pageSecrets`) | HTTP page clamped to `maxListPage` and page size to 100; gRPC page from an int32, page size to 100 | `FuzzPageSecretsArithmetic` (this PR), over the range those callers produce |
| `internal/core/secret_listing_query.go:100,402` | same listing filters | none |
| `internal/core/audit_page.go:160` | audit list request | none |
| `server/http/handlers/audit.go:124`, `server/grpc/services/audit_service.go:209` | audit list request | none |
| `server/grpc/services/role_service.go:212`, `server/http/handlers/shares_query.go:173` | list request | none |
| `internal/core/share_recipients.go:148` | list request | none |
| `internal/storage/store/local_secrets.go:1427`, `local_users.go:509`, `local_audit_list.go:61` | storage layer, after `clampPage`/`clampPageSize` | none |
| `cli/cmd/secret_crud.go:956,1014` | CLI flags | none |

### Read limits (`io.LimitReader(r, n+1)`)

Constant limits (`maxSecretFileSize+1`, `maxBundleSize+1`, `ackReadCap+1`,
`maxK8sStatusBytes+1` and the others, all declared as constants of at most
64 MiB) cannot wrap: the compiler evaluates the sum.

The limits that are variables:

| Site | Limit source | Harness |
| --- | --- | --- |
| `internal/backupfmt/gzipdrain/gzipdrain.go` (`DrainGzip`) | `--max-entry-bytes` flag of `restore` (`server/admin/restore.go:167`) | `FuzzDrainGzipLimitArithmetic` (this PR) |
| `internal/backupfmt/reader.go:194,259` (`readCapped`, streaming copy) | `--max-entry-bytes` and `--max-total-bytes` flags of `restore` | `FuzzReadCappedArithmetic` (this PR) covers `readCapped`; the line-259 copy shares the arithmetic but is not driven separately |
| `pkg/bundleverify/bundleverify.go:756` (`streamComponent`) | manifest `size` field | `FuzzComponentSizeArithmetic` (this PR) |
| `cli/internal/sigverify/sigverify.go:198` | parameter; every caller passes a constant | none needed |

## Harnesses added by this change

| Kind | Target | Reference | Planted variant that the boundary seeds kill |
| --- | --- | --- | --- |
| stream size cap | `internal/backupfmt/gzipdrain` `FuzzDrainGzipLimitArithmetic`, `internal/backupfmt` `FuzzReadCappedArithmetic` | accept/refuse from big-integer comparison | cap narrowed to `uint32` |
| duration / TTL | `internal/core` `FuzzDynamicTTLArithmetic` | `seconds * 1e9` and the clamps in big integers | override ceiling removed |
| pagination | `internal/core` `FuzzPageSecretsArithmetic` | window and page count in big integers | offset narrowed to `int32` |
| manifest length field | `pkg/bundleverify` `FuzzComponentSizeArithmetic` | accepted iff declared size equals the entry length | declared size compared as `uint32` |

Each planted-variant test first shows the variant passing every value the
existing tests and callers use, then shows a boundary seed reporting it.

The `backupfmt` cap oracle found a production defect, issue #5844: at a cap of
exactly `MaxInt64`, `io.LimitReader(r, limit+1)` wraps to a negative bound and
reads nothing. It is reachable through the restore flag:
`admin restore --max-total-bytes 9223372036854775807` makes `DrainGzip` skip
the gzip CRC/trailing-data check it exists for, and `readCapped` returns 0
bytes with a nil error when both restore caps are `MaxInt64`. Until #5844 is
fixed, the oracle skips exactly those caps (known open #5844, logged on every
skip), and `TestArithCapKnownOpenStillOpen` fails once they stop being
reported, so the fix for #5844 must delete the skip. Separately,
`maxTotal-totalRead` overflows only for `maxTotal < 0`, which `ExtractArchive`
never passes (it replaces `maxTotal <= 0` with the default); that is an
out-of-domain skip, not a known-open one.

## What the oracle does NOT verify

- Arithmetic that is not routed through a harness. A conversion buried in a
  helper nothing drives is still unchecked; the tables above say which sites
  have a harness.
- That an operand is reasonable. `a*b` computed exactly can still be an
  unreasonable size; the oracle sees numbers, not where they came from.
- Reachability. Each harness states the range its callers can produce; values
  outside that range are skipped, not judged.
- Floating point, and arithmetic inside third-party modules.
- `make([]T, n)` sizing beyond the sites named above.
- Behaviour on 32-bit `int`. The reference runs on the build platform's `int`.
- Storage-layer `LIMIT`/`OFFSET` as the database applies them.

## Running

```
go test ./internal/fuzzutil/arithcheck
go test ./internal/backupfmt -run 'ArithCap|Arithmetic$'
go test ./internal/core -run 'DynamicTTL|PageSecrets'
go test ./pkg/bundleverify -run 'ComponentSize'
go test ./internal/core -run '^$' -fuzz '^FuzzDynamicTTLArithmetic$' -fuzztime 5m
```

The targets are registered under `scripts/fuzzing/targets.d/`.
