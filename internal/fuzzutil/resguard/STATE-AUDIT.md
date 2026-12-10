# resguard budget state audit (2026-12-10)

Which budgets depend on process state (cold or warm, filled pool or cache, first call)
or on a hostile branch missing from the calibration corpus. Measured with
`scripts/fuzzing/resguardmeasure` (see README.md) on the Mac against `main` at a4b41cf0c,
the same tree as `origin/main` for every measured path. Nothing in this audit changes a
budget number, a calibration corpus or the meter code.

**Result: no seed fails its own budget in a fresh process today.** 1354 meter rows over
35 budget files, 24 packages; the full run takes 6 to 9 minutes (6m01s and 8m54s, two runs).

## Item 1: every budget

`worst cold` is the highest cold cost over the replayed seeds as a share of that seed's
ceiling (any non-advisory meter). `abs` lists the meters judged by their absolute ceiling
alone: `UseAbsolute`, except mysql and pgx `alloc_bytes` which are `UseBoundedAbsolute`
(claimed-length product cap). `calib` is the calibration corpus size from the JSON.
Each budget file is `testdata/resguard*.json` in the package listed.

| target | package | meters | abs | calib | worst cold |
|---|---|---|---|---|---|
| aws_kms | fuzz/thirdparty/aws | alloc_bytes mallocs cpu_ns net_bytes_in net_bytes_out | - | 9 | 26.5% |
| aws_secretsmanager | fuzz/thirdparty/aws | alloc_bytes mallocs cpu_ns net_bytes_in net_bytes_out | - | 9 | 30.6% |
| aws_sts | fuzz/thirdparty/aws | alloc_bytes mallocs cpu_ns net_bytes_in net_bytes_out | - | 9 | 29.6% |
| awskms_response | fuzz/thirdparty/awskms | alloc_bytes mallocs cpu_ns | - | 12 | 28.2% |
| awss3_putobject | fuzz/thirdparty/awss3 | alloc_bytes mallocs cpu_ns | - | 12 | 19.3% |
| azure_getsecret | fuzz/thirdparty/azure | alloc_bytes mallocs cpu_ns net_bytes_in net_bytes_out | - | 12 | 25.5% |
| azurekeys_response | fuzz/thirdparty/azurekeys | alloc_bytes mallocs cpu_ns | - | 12 | 28.0% |
| bcrypt_roundtrip | fuzz/thirdparty/bcrypt | alloc_bytes mallocs wall_ns | - | 16 | 10.7% |
| mongo_decompress_payload | fuzz/thirdparty/compress | alloc_bytes mallocs | - | 36 | 3.1% |
| cors_serve | fuzz/thirdparty/cors | alloc_bytes mallocs cpu_ns wall_ns | - | 36 | 4.8% |
| kinloader_pipeline | fuzz/thirdparty/kinopenapi | alloc_bytes mallocs cpu_ns wall_ns | - | 32 | 30.6% |
| kin_visitjson | fuzz/thirdparty/kinopenapi | alloc_bytes mallocs cpu_ns wall_ns | - | 52 | 45.9% |
| mongo_reply | fuzz/thirdparty/mongodb | alloc_bytes mallocs cpu_ns | - | 12 | 23.7% |
| mysql_handshake | fuzz/thirdparty/mysql | alloc_bytes mallocs cpu_ns | alloc_bytes (bounded) cpu_ns mallocs | 9 | 23.9% |
| mysql_prepared | fuzz/thirdparty/mysql | alloc_bytes mallocs cpu_ns | alloc_bytes (bounded) | 6 | 22.9% |
| mysql_query | fuzz/thirdparty/mysql | alloc_bytes mallocs cpu_ns | alloc_bytes (bounded) | 9 | 20.7% |
| pgx_copy | fuzz/thirdparty/pgx | alloc_bytes mallocs cpu_ns | alloc_bytes (bounded) | 9 | 17.5% |
| pgx_extended | fuzz/thirdparty/pgx | alloc_bytes mallocs cpu_ns | alloc_bytes (bounded) | 6 | 12.0% |
| pgx_handshake | fuzz/thirdparty/pgx | alloc_bytes mallocs cpu_ns | alloc_bytes (bounded) cpu_ns mallocs | 15 | 26.1% |
| pgx_simplequery | fuzz/thirdparty/pgx | alloc_bytes mallocs cpu_ns | alloc_bytes (bounded) | 12 | 12.3% |
| pgx_ssl | fuzz/thirdparty/pgx | alloc_bytes mallocs cpu_ns | alloc_bytes (bounded) cpu_ns mallocs | 12 | 28.2% |
| precis_enforce | fuzz/thirdparty/precis | alloc_bytes mallocs wall_ns | - | 32 | 21.8% |
| redis_reply | fuzz/thirdparty/redis | alloc_bytes mallocs cpu_ns | - | 21 | 21.9% |
| ssh_authorizedkey | fuzz/thirdparty/ssh | alloc_bytes mallocs wall_ns | - | 24 | 12.0% |
| webauthn_cose | fuzz/thirdparty/webauthn | alloc_bytes mallocs wall_ns | - | 16 | 20.6% |
| backupfmt_extract | internal/backupfmt | alloc_bytes mallocs cpu_ns wall_ns live_heap disk_blocks disk_bytes disk_files write_bytes | disk_blocks disk_bytes write_bytes | 9 | 12.6% |
| azure_connector_response | internal/connect | net_bytes_in net_bytes_out sleep_ns | sleep_ns | 20 | 25.0% |
| keylifecycle_crash | internal/encryption | disk_bytes | disk_bytes | 6 | 0% (0 B of 129648 B, cold and warm) |
| k8ssync-fetcher-resource | internal/k8ssync | alloc_bytes dials net_bytes_in | dials net_bytes_in | 64 | 19.1% |
| digitorus_timestamp | internal/libconformance | alloc_bytes mallocs | - | 48 | 63.5% to 70.6% |
| goxmldsig_c14n | internal/libconformance | alloc_bytes mallocs | - | 120 | 14.6% |
| goxmldsig_sig | internal/libconformance | alloc_bytes mallocs | - | 24 | 21.3% |
| logging_redaction | internal/logging | alloc_bytes mallocs cpu_ns log_bytes wall_ns | - | 16 | 25.6% |
| authz_diff | server/authzdiff | alloc_bytes mallocs cpu_ns wall_ns | alloc_bytes mallocs | 950 | 39.5% |
| authcache_differential | server/middleware | alloc_bytes mallocs cpu_ns wall_ns | - | 16 | 24.5% |

cpu_ns and wall_ns are advisory in the tool: never flagged, never counted toward cold failures.
