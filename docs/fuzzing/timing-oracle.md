# Timing oracle for secret comparisons (ORACLE-CT-1)

A statistical, opt-in check that the time spent on a secret-dependent decision does not
depend on how much of the presented value is right. It is a test helper
(`internal/fuzzutil/timingct`) plus one gated test per wired point. It never runs in CI:
every measurement needs `KEYORIX_TIMING=1`, and without it the tests skip.

It complements two older tools and does not replace them:

- `scripts/timing-constant-time` (K12) measures the leaf primitives in isolation.
- `internal/timingcheck` (TIMING-MEASURE-1, build tag `timingcheck`, `docs/fuzzing/timing-measurement.md`)
  measures real functions and the HTTP path with a larger report. The login
  existence question is covered there and in `login-timing-analysis.md`; it is a known
  policy question and is not part of this oracle.

`timingct` is the small version meant to sit next to the code: a point is wired by a
`_test.go` file of 20-40 lines in the package that owns the comparison, so unexported
functions can be measured and the point stays measured as the code moves.

## Inventory of comparison points

"CT" = `crypto/subtle.ConstantTimeCompare` (or `hmac.Equal`, which wraps it). "Early
exit" lists what the code does before or besides the compare; a length or prefix check on
a public constant is listed because it is a branch, not because it depends on the secret.
Line numbers are for `main` at the time of writing.

| Point | Package / function | Primitive | Early-exit paths |
|---|---|---|---|
| Session token | `internal/core/auth.go:1151` `sessionRowLiveForToken`; cache `server/middleware/auth.go:245` | token is SHA-256 hashed, then looked up by hash (DB index, Go map); the stored digest is compared with `!=` | plain string `!=` on two hex digests; the hash makes the digest unsteerable. Index and map lookups are not constant time |
| PAT | `internal/core/pat.go:330,426`, `server/middleware/auth.go` | hashed lookup (`GetPersonalAccessTokenByHash`) | no byte compare of the secret; prefix check on `kx_pat_`; lookup by hash |
| Machine token | `internal/core/machine_token.go:612,688` | hashed lookup, same shape | as PAT |
| Metrics bearer | `server/http/router.go` `metricsHandlerFor` | CT | `len(auth) < 8` and `auth[:7] != "Bearer "` (public constant); CT returns at once on a length mismatch |
| Operator / k8ssync health bearer | `operator/cmd/main.go:214`, `internal/k8ssync/health.go:139` | CT | same two branches |
| SCIM bearer | `server/middleware/scim.go:28` | CT | empty configured token denies before the compare; length mismatch |
| CSRF session-bound token | `server/middleware/csrfguard/keyring.go:164` | CT | missing header, wrong version or unknown key id return earlier (the key id is public); length mismatch |
| Bootstrap token | `internal/core/auth_bootstrap.go:288` | CT | length mismatch |
| MFA TOTP | `internal/core/mfa.go:1033` `validateTOTPStep` | CT over the three allowed steps | returns on the first matching step, so the number of steps tried depends on the delta of a correct code |
| MFA recovery code | `internal/core/mfa.go` `VerifyMFALogin` | SHA-256, then `ConsumeMFARecoveryCode` lookup by hash | none on bytes; DB lookup by hash |
| Password hash | `internal/core/auth.go` (`VerifyPasswordCredentials`) | `bcrypt.CompareHashAndPassword` | missing user runs a dummy compare; existence timing is the known policy question |
| Recovery key (CLI/API) | `internal/recoverykey/recoverykey.go:136` `Verify` | CT over hex digests | malformed input refused before hashing (depends only on the presented value) |
| Recovery key ceremony | `server/admin/recovery_key_ceremony.go:544`; `server/admin/recovery_key.go:210,254` | CT in the ceremony; `==` / `!=` on stored `KeyHash` strings in `recovery_key.go` | `recovery_key.go` compares hex digests with plain string operators |
| Backup manifest MAC | `internal/backupfmt/manifest_sign.go:61` `VerifyManifestSignature` | `hmac.Equal` over hex | empty signature returns before the MAC is computed |
| Audit checkpoint / seal / retention / key transition MACs | `internal/auditverify/checkpoint.go:75,189`, `seal.go:136`, `retention.go:139-173`, `keytransition.go:81,86`, `verifystate.go:96`; `internal/core/audit_seal.go:257,478,583`, `audit_retention_anchor.go:283` | `hmac.Equal` over hex | length mismatch only. `internal/auditverify/verify.go:756` and `witness_check.go:62` compare seal digests with `!=` |
| Keyset codec MAC and key check value | `internal/pqwrap/keyset.go:299,304,485,515` | `hmac.Equal` | none beyond length |
| Shamir commitment | `internal/crypto/shamir_provider.go:110` | `hmac.Equal` | none beyond length |
| TPM sealed blob KEK id | `internal/crypto/tpm_blob.go:153` `kekIDMatches` | CT over an HKDF-derived id | none beyond length |
| KMS envelope version MAC | `internal/crypto/azurekms/azurekms.go:314` | `hmac.Equal` | none beyond length |
| DEK/encryption checks | `internal/encryption/sweep_verify.go:378`, `keymanager_rotation.go:315` | CT | none beyond length |
| Release checksums (update bundle) | `internal/releaseverify/verify.go:176` | CT over SHA-256 | the file is refused or missing before the compare; digests are public |
| Signature bundle checks | `cli/internal/sigverify/checks.go:273,318`, `rekor.go` | `bytes.Equal` on public digests and signatures | not secret data; listed for completeness |
| ACME cache lock holder | `internal/acmecert/cache.go:374,398` | CT | none beyond length |
| Two-entry confirmation | `internal/crypto/passphrase.go:272`, `cli/cmd/prompt_confirmed.go:50` | CT | none beyond length |

## The harness (`internal/fuzzutil/timingct`)

- **Two classes.** Class 0 is the fixed input, class 1 is a fresh random input per
  operation. For a byte comparison, class 0 is the near-match (the secret with the last
  byte changed) so both classes are rejected and any time difference is about how far the
  comparison looked, not about the outcome. A class that is simply "correct" would also flag
  code whose accepted path legitimately does more work.
- **Hashed points.** When the input is hashed or parsed before the compare, a repeated fixed
  input trains the branch predictor and caches and reads as a difference unrelated to the
  secret. Those points use `Target.Class0` so both classes use fresh inputs (see
  `internal/recoverykey/timing_oracle_test.go`).
- **Equal preparation.** Both classes go through the same random fill before each timed
  batch, so one class does not start from a more disturbed cache or predictor. (An earlier
  version let only the random class pay for the random source and flagged every point.)
- **Interleaving.** The class of each batch is a coin flip from `crypto/rand`; one timed
  batch is `BatchSize` operations, and the sample is the batch time per operation.
- **Cropping.** Welch's t is computed after cropping the combined sample at the 100, 99, 95
  and 90th percentile; the crop with the largest `|t|` is reported for the round.
- **Rounds and threshold.** `|t| >= 4.5` (dudect's convention) marks a round. A point is
  reported as a leak only if **every** round is marked with the **same sign**. Three rounds by default;
  a constant-time function would have to cross 4.5 three times in a row in one direction.
- **Parameters.** `Config{Rounds, Batches, BatchSize, Warmup, Threshold}`, overridable
  without code changes by `KEYORIX_TIMING_ROUNDS`, `KEYORIX_TIMING_BATCHES`,
  `KEYORIX_TIMING_BATCH_SIZE`.

Run one point, the controls, or all of them:

```
KEYORIX_TIMING=1 go test ./internal/fuzzutil/timingct -run TestControl -v
KEYORIX_TIMING=1 go test ./internal/recoverykey ./internal/backupfmt ./internal/auditverify ./internal/crypto -run TestTimingOracle -v
KEYORIX_TIMING=1 go test ./server/http -run TestTimingOracle -v
```

### Controls

`TestControl_EarlyExitIsFlagged` (a planted short-circuiting comparison must be flagged),
`TestControl_ConstantTimeIsNotFlagged` (`subtle.ConstantTimeCompare` must not be) and
`TestControl_StringEqualityScale` (plain `==` on a 4096-byte string must be flagged; the
64-byte case is logged, not asserted). A verdict from a point is only worth reading when the
controls pass on the same machine in the same session.

### Wired points

| Test | Point | Classes |
|---|---|---|
| `internal/recoverykey` `TestTimingOracle_Verify` | recovery key Verify | fresh key with its own hash / fresh key with another key's hash |
| `internal/backupfmt` `TestTimingOracle_VerifyManifestSignature` | backup manifest MAC | signature wrong in last digit / random hex |
| `internal/auditverify` `TestTimingOracle_CheckpointSignatureValid` | audit checkpoint MAC | same |
| `internal/crypto` `TestTimingOracle_KEKIDMatches` | TPM blob KEK id | near-match key / random key |
| `server/http` `TestTimingOracle_MetricsBearer` | metrics bearer, through the real handler | bearer wrong in last byte / random |

## Measuring on a server

The Mac result is a smoke test of the harness, not a measurement of the code.

- Quiet, otherwise idle bare-metal host; performance governor, turbo and SMT off, one core
  pinned (`taskset -c <cpu>`, `GOMAXPROCS=1`), nothing scheduled. One fixed Go toolchain; build
  the test binary once (`go test -c`) and run the binary.
- Raise the sample: for example `KEYORIX_TIMING_BATCHES=2000000 KEYORIX_TIMING_ROUNDS=5`.
  Run at least three separate invocations and compare sign and size.
- A flag that changes sign between invocations is noise. A flag that reproduces in sign and
  size is a lead to read the code, not yet a finding.

## Limits

- A negative result means "no constant shift above the detection floor with N samples on
  this machine", never "constant time". The floor is the standard error of the effect, which
  the per-round `effect` column lets a reader judge.
- Fixed-vs-random classes can create artefacts (repeated inputs, uneven preparation). The
  harness equalises preparation, and `Class0` exists for the hashed points; any new flag needs
  a control on the same input shape before it is believed.
- Short comparisons (a 32 to 64 byte `==` or CT compare) differ by well under a nanosecond
  between a first-byte and a last-byte mismatch. That is below what a laptop resolves and is
  also far below what a remote caller resolves through network jitter.
- Points behind a database or hash lookup are not covered; the lookup time depends on the
  index, not on a byte compare in Go.

## Adding a point

Write a `_test.go` file in the owning package. Build the secret and the near-match outside the
clock, give `Target.Op` the smallest call that contains the compare, call `timingct.Run`, and fail
on `res.Leak`. If the point hashes or parses its input first, set `Class0` and `Random` so both
classes use fresh inputs. Keep the sample small enough that the test finishes in well under a minute.
