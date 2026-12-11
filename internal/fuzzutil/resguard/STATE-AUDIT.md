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

## Item 3: flagged targets

Causes: (a) bound below the protocol default, (b) factors calibrated on few small seeds,
(c) cold-process or first-call state, (d) harness's own server allocation counted,
(e) known upstream amplification not exempted with an expiry. Every fix below is a
proposal; none is applied here.

### Flagged by measurement (cold above 70% of ceiling, or cold/warm above 1.5)

Both full runs flagged the same set, except digitorus (right at the threshold).

| target | measured | cause | smallest fix (proposal) |
|---|---|---|---|
| authz_diff | 92 of 104 seed/meter rows cost more than 1.5x as much cold as warm, up to 3.8x; worst cold 39.5% of the 38.6 MB ceiling, mallocs 3.8x warm | (c) | warm the authorization matrix unmetered before `Calibrate` and before the first `Measure`; the margin today is 2.5x, so this is not failing |
| kin_visitjson | mallocs seed#3 67 cold vs 16 warm, seed#4 57 vs 7, ceiling 146 (45.9%) | (c) | unmetered first call before calibrating; this is the thinnest margin of the cold-state group (2.2x) |
| kinloader_pipeline | alloc seed#12 1.71x warm, 5% of ceiling | (c) | none needed; same unmetered warm-up as kin_visitjson covers it |
| logging_redaction | alloc 5.3x to 6.6x warm, worst 25.6% | (c) | unmetered warm-up (first redaction builds its state) |
| precis_enforce | alloc seed#5 54.8x, seed#6 31.0x warm (first use of the profile tables), worst 21.8% | (c) | unmetered warm-up |
| webauthn_cose | alloc 26x to 55x warm, worst 20.6% | (c) | unmetered warm-up |
| digitorus_timestamp | worst seed is the empty input: 3016 to 4768 B across runs (63.5% and 70.6% of its 6752 B floor ceiling); cold/warm only 1.1x to 1.3x | (b), not state | the ceiling is the floor of a corpus of valid requests plus a couple of small DER shapes; add empty and tiny inputs to the calibration corpus so the floor reflects them |

The cold-state group is harmless today because each ceiling is p99 of warm samples times 4
and cold is at most 46% of it; it would fail if first-call cost grew about 2x
(kin_visitjson) or the calibration were redone with more warm-up (it would shrink the
ceiling toward warm cost and make a cold first seed fail, which is the pgx pattern).

### Flagged by reading: size-claiming protocols and server-side allocation

| target | finding | cause | smallest fix (proposal) |
|---|---|---|---|
| redis_reply | `FuzzRedisReply` skips any RESP header claiming above 4096 (`redisDeclaredAllowance`), so a large claim is neither in the calibration corpus nor budgeted; the characterisation test logs and never asserts, so an upstream fix would go unnoticed and the skip would stay forever | (e) | known-amplification exemption with an expiry test: assert the 1e6-claim cost is still above the allowance-class cost, so the test fails (and the exemption is removed) when upstream stops amplifying; no calendar date, per the guard rollout contract |
| mongo_reply | calibration uses four honest-length replies (length mode 0); the over- and under-claiming length modes run only as replay seeds. Replay is clean (worst 23.7%), so this is a gap in the corpus, not a failure | (b) | add one over-claiming seed (declared length at `maxWireLen`) to the calibration corpus |
| mysql_handshake, mysql_prepared, mysql_query | claims are covered: `UseBoundedAbsolute("alloc_bytes", 16 MiB)`, ceilings 16.9 MB. The harness comment already states the meter cannot separate the test server's allocation | (d) structural | none; keep the comment |
| pgx_* (5 budgets) | covered by `UseBoundedAbsolute`; the replay set contains the 775 MB claim seed. Measured read-only: worst cold 28.2% (pgx_ssl, ceiling 286848 B), no cold failure on main | (d) structural | out of scope here (FIX-PGX-BUDGET-1) |
| webauthn_cose | the huge declared-length CBOR array is deliberately kept out of calibration (it is the hostile shape the budget must catch); replay seed passes | by design | none |
| mongo_decompress_payload | decompression bomb stays on the per-byte slope with an absolute cap (INV-RES-absmax-for-decompression); 2 of 5 replay seeds produce no sample | by design | none |

In-process hostile server inside the measured window (the probe counts process-wide, so the
server goroutine's allocation is added to the code under test): redis_reply, mongo_reply,
mysql_*, pgx_*, aws_kms, aws_secretsmanager, aws_sts, awskms_response, awss3_putobject,
azure_getsecret, azurekeys_response, k8ssync-fetcher-resource, azure_connector_response
(cause d). None is over 31% cold today, so none is a live defect. For redis, mongo, mysql
and pgx the server's allocation can scale with the claim; the smallest fix is to build the
reply bytes before `Measure` and write that slice from the handler, so the per-input server
cost is the write only. For the HTTP targets the canned body is proportional to the seed.

### Sampling explains why a warm replay says clean

Expensive meters run on a cadence (every 32nd or 64th input) and the first input of a
process is always sampled, so a warm replay judges alloc on almost none of its seeds while a
cold process judges the first one. `RESGUARD_SAMPLE_EVERY=1` makes every seed measured; the
tool sets it. Seeds that never reach `Check` (skipped before it, or the fuzz function is
not a budget target) are listed in `nosample.tsv` of a run and not counted.

### Limits of this audit

- Seeds replayed are the `f.Add` and `testdata/fuzz` seeds, not the `Calibrate` input
  itself; a branch missing from calibration is found by reading the corpus (above).
- Absolute figures vary run to run by a few percent (digitorus by 60%, on a 3 KB value);
  only the stable flags in the first table are findings.
- The Mac runs Go on darwin/arm64; Linux rig numbers differ in absolute terms.
