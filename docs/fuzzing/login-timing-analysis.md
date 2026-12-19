# Login existence timing: where the ~400 µs comes from (structural analysis)

Status: analysis only. Nothing here changes behaviour, and nothing here claims the
difference is or is not exploitable beyond what the code and the quoted measurements
support. The structural facts are pinned by
`internal/timingcheck/login_structure_test.go` (`TestLoginStructure_*`, untagged, runs in
`go test ./internal/timingcheck/`). That test counts storage operations; it does **not**
time anything.

## 1. The measurement (quoted as given)

`internal/timingcheck`, see `timing-measurement.md`. Classes: **A** existing user, wrong
password; **B** missing user.

- `inproc/core.VerifyPasswordCredentials`, 3 seeds: `leak_detected`, mean shift of about
  400-445 µs (A slower than B); detectable effect floor about 450-525 µs.
- `http/login-existence`, 1 seed: `leak_detected`, same size range.
- Both targets run per-account lockout **enabled** with an unreachable `MaxAttempts`
  (`targets_inproc_test.go` `newCore`), bcrypt at `bcrypt.MinCost`, SQLite in-memory
  (shared-cache DSN, one connection).

Both classes run one bcrypt comparison (dummy hash for B, `auth.go:54`; real hash for A,
`auth.go:86`), so bcrypt does not explain the shift (the dummy hash is regenerated at the same
cost as the seeded user's hash, `bcrypt_cost.go:46-52`).

Reading of the numbers that this document does **not** add to: the shift is about as large
as the floor, so the measurements say "present, reproducible in sign, size roughly at the
detection limit". I have not re-run any timing.

## 2. Line-by-line difference table (failed login, existing user vs missing user)

Operation counts are from the structural test (production SQLite dialect, statements
recorded under gorm). "read/write/tx" = SQL statements and BEGIN..COMMIT pairs.

| # | Step | Class A (existing, wrong pw, lockout on) | Class B (missing user) | file:line | Storage ops |
|---|------|------------------------------------------|------------------------|-----------|-------------|
| 1 | user lookup | `GetUserByUsername` finds the row | same call, `ErrRecordNotFound` -> i18n text + wrapped `ErrUserNotFound` (B-only error construction, `fmt.Errorf`, `i18n.T`) | `core/auth.go:50`, `store/local_users.go:191` | 1 read each |
| 2 | storage-error classification | not executed | `IsUserNotFound` check, returns `"invalid credentials"` | `auth.go:55-66` | none |
| 3 | bcrypt | not executed here | dummy hash compare, same cost | `auth.go:54` (B) | none |
| 4 | lock gate | `loginLocked`: policy check, stored lock field, `accountFailuresSpent` (in-memory fallback map count under a mutex) | not executed | `auth.go:72`, `login_lockout.go:56-79`, `auth_budget.go:362` | none (memory) |
| 5 | SSO refusal | `ssoLocalLoginRefused`: native account returns false without a read | not executed | `auth.go:81`, `sso_local_login.go:51` | none for a native account |
| 6 | bcrypt | real hash compare | (step 3) | `auth.go:86` | none |
| 7 | failed-attempt counting | `recordFailedLogin`: shard mutex, then **a transaction**: BEGIN, `LockUserForUpdate` (SELECT, `FOR UPDATE` on PostgreSQL only), `UpdateLoginLockoutState` (UPDATE of 4 columns), COMMIT; then reflect the persisted fields onto the struct, then `settle()` (no owed rows unless the lock trips) | not executed | `auth.go:87`, `login_lockout.go:120-159`, `:160-205`, `audit_owed.go:146` | **1 tx, 1 read, 1 write** |
| 8 | audit row on trip | only when the failure trips the lock (`account.locked`, pending record + append: a second transaction) | n/a | `login_lockout.go:199-203` | 0 unless tripping |
| 9 | return | `"invalid credentials"` | `"invalid credentials"` | | none |

Totals for a failed login in core, from the test:

- A: 2 reads, 1 write, 1 transaction (`read users, begin, read users, write users, commit`).
- B: 1 read, 0 writes, 0 transactions (`read users`).
- Lockout disabled: A and B are both `read users` (identical). The test asserts this, so the
  counting transaction is the *whole* storage difference between the classes.
- Locked account: `read users` only (no transaction, no write); the tripping attempt itself is
  two transactions (lock + owed audit settle).

### What the HTTP layer adds (`server/http/handlers/auth.go`)

Everything username-independent, before the credential check: `IsLoginRateLimited` and
`ReserveLoginAttempt` (per-IP, keyed on the IP, `auth.go:27,80`), body decode. After the
verdict: the response is built, and `auth.login_failed` is written **asynchronously**
(`goSafe`, `auth.go:293`) with the same event for both classes (the test pins that the
operation list of `LogAuthFailure` is the same for an existing and a missing username).
The goroutine runs after the response, so it is not in the request's own latency, but it
competes for the (single, in the measurement) SQLite connection with the next request;
that is class-independent in shape and not measured.

## 3. Which differences plausibly cost hundreds of µs (hypotheses, no numbers measured here)

I did not measure per-statement cost. By construction only:

- **SQLite in-memory, one connection (the measured setup).** The only class-A-only work with
  an I/O-shaped component is the transaction: BEGIN, a second `SELECT` of the user row, an
  `UPDATE` (gorm also runs it inside its own default-transaction handling, already covered
  by the surrounding tx), and COMMIT, plus the mutex and in-process bookkeeping. With no
  disk, no fsync and no network these are CPU and cgo/driver round trips; four round trips
  at 100 µs each would be 400 µs, which is the observed order of magnitude, but that is an
  arithmetic coincidence until someone times the statements. The B-only work (error
  construction, i18n lookup) is expected to be microseconds.
- **PostgreSQL.** The same four round trips are network round trips (BEGIN, SELECT ... FOR
  UPDATE, UPDATE, COMMIT), plus a WAL flush at COMMIT unless `synchronous_commit` is off, and
  the row lock. The structural difference is identical; the cost per operation is
  expected to be larger by the network RTT and the commit flush, so the shift is expected to
  be larger, not smaller, in a networked deployment. Not measured. The measured setup does not
  say whether the shift survives network jitter at the attacker's end (section 4).

The hypothesis in the task ("failed-attempt counting in a write transaction") matches the
structural data: it is the only operation present in A and absent in B that touches storage,
and removing it (lockout off) makes the operation lists identical. The structural test does
not show that this transaction is what accounts for the *time* shift, only that nothing else
in storage could. CPU-only A-only work (steps 4, 5, the struct copy) is not excluded as a
contributor of some tens of µs; it was not separated.

## 4. What an attacker needs

- **Choosing the class:** yes. The attacker picks the username in an unauthenticated request
  (`POST /auth/login`, body `{username,password}`); a candidate name is class A if it exists,
  class B if not. That is the point of the oracle: the class is the unknown.
- **Per-IP limit:** `IsLoginRateLimited` / `ReserveLoginAttempt`, `LoginMaxAttempts = 10` per
  `LoginWindow = 15m` per IP (`core/rate_limit.go:53-55`), counted for every attempt of either
  class (reserved before the credential check, only a *delivered* login returns its slot).
  Rotating source IPs lifts it; behind a trusted proxy the client IP comes from the forwarded
  header (the timing harness exploits that on loopback with `X-Forwarded-For`).
- **Per-account lockout (class A only):** default `MaxAttempts = 5` failures per `Window = 15m`
  (`config_security.go:199-210`), exponential cooldown 1m up to 1h. Once locked, the existing
  user answers on the locked path, which is `read users` + dummy bcrypt and **no transaction**
  (pinned by `TestLoginStructure_LockedAccountWritesNothing`), so it looks like class B in
  storage terms. Consequences, both from the code: (a) at most about 5 slow class-A samples per
  account per window before the account stops showing the signal; (b) an attacker who wants to
  resample must wait out the cooldown. Class B has no equivalent limit beyond the per-IP one.
  The measurement used `MaxAttempts = MaxInt32`, i.e. it measured a regime an attacker facing
  production defaults cannot sustain per account.
- **What the HTTP layer adds:** per-request noise (TCP, TLS if any, proxy, scheduler). The
  harness's HTTP floor is quoted above; a remote attacker's floor is not known.
- **Not available to the attacker:** the verdict is identical (`401 Invalid credentials`, same
  body) for both classes; only time differs.

## 5. What is NOT known

- Per-statement cost on either backend; whether the transaction is the dominant share of the
  ~400 µs.
- Whether the effect is visible from a network position through production proxies/TLS; the
  documented measurement is loopback.
- Whether repeated samples against one account are feasible given the 5-failure lockout and the
  per-IP budget (arithmetic above bounds it; no attack was run).
- Whether *real* users' stored bcrypt cost equals the cost of the dummy hash (fixed at 12 in
  `bcrypt_cost.go:28`). If an installation's `PasswordHashCost` differs from 12, or users
  were hashed under an older cost, class A (real hash) and class B (dummy hash) differ in
  bcrypt time by a factor `2^(cost difference)`, which would dwarf 400 µs. The measurement ran
  at MinCost for both and cannot show this. Open question; not checked in code beyond the
  constant.
- Whether production's gorm logger affects class B (`factory.go:191` sets it Silent, so the
  "record not found" line the harness had to silence is not emitted in production either).
- Anything about MFA-enabled users, locked accounts as an existence signal (locked path costs
  one read + dummy bcrypt; its relation to B was not timed), SSO-linked users, expired one-time
  passwords or the successful-login path.

## 6. Documented vs undocumented

- The counting transaction is **intentional and documented** (`login_lockout.go` header and
  `recordFailedLogin`; ADR-040 amendment; `timing-measurement.md` Limits: lockout is
  deliberately enabled in the measured setup).
- The code documents that bcrypt is equalised and why (`auth.go:51-53`, the locked path
  comment at `auth.go:66-71`). **No document says the lockout bookkeeping is an accepted or
  rejected timing difference.** The comment at `auth.go:66-71` reasons about the locked path
  only. This is the open question for the owner: *is a storage-sized existence difference on
  the wrong-password path accepted, given the lockout and the per-IP limit?* The structural
  test lists nothing else that differs, so every storage difference is the documented
  lockout, and the open question is policy, not an undiscovered code path.

## 7. Options if the owner decides to equalise (none implemented)

| Option | How | Trade-offs |
|--------|-----|------------|
| Dummy-row bookkeeping for a missing user | On not-found, run the same BEGIN / SELECT / UPDATE / COMMIT against a fixed sentinel row (or a throwaway table) | Equalises operation count by construction (the structural test would turn red and be re-pinned to "equal"). Needs a sentinel row that exists on every deployment and is excluded from user listings, backups, SCIM; a write per *unknown-username* attempt means an unauthenticated writer (write amplification under the per-IP limit only; lock contention on one row under a flood, which is a new availability coupling). Cost per op still differs unless the statements match (row size, indexes). |
| Make A's bookkeeping asynchronous | Count failures after the response (queue or goroutine) | Removes the sync cost from A, but the counting becomes eventually consistent: the TOCTOU the shard mutex and `FOR UPDATE` close (`login_lockout.go:100-119`, `#5424`) reopens, a burst could exceed `MaxAttempts`; crash loses counts unless queued durably; the async write still competes for the connection (a smaller, still class-dependent, effect on the next request). Conflicts with the documented "no uncounted failure" design. |
| Pad to a fixed floor | Sleep or spin B (and A) up to a constant deadline | Cheap, no storage change; constant-time padding is brittle (deadline above the slowest legitimate path, tail latency, DoS amplification, CPU/time-resolution assumptions) and the harness measures a mean shift, which padding must beat everywhere. |
| Accept and document | Record that the signal is bounded by the lockout (about 5 samples/account/window) and per-IP limits | No code change; needs the owner's statement that the bounded oracle is acceptable, and it keeps a standing `leak_detected` in the timing harness (it should then carry an `expected` annotation). |
| Make class B count too | Count unknown usernames in a per-IP or global in-memory budget | Equalises *information* not time; the in-memory part is cheap; does not address the storage round trips. |

Recommendation: first time the four statements separately (a measurement, not a code
change) so the options are compared on measured cost; then decide between "accept and
document" and "dummy-row bookkeeping". Do not pick the asynchronous option without a
design for the lockout race.

## 8. What the structural test proves and does not

Proves: for the production SQLite dialect, the exact ordered list of storage operations
for A, B, A-with-lockout-off, a locked account, a tripping attempt, and that
`LogAuthFailure` is username-independent. Red check: running the same assertions with the
lockout disabled for class A (the only variable) fails with `got [read users] want [read
users begin read users write users commit]`.

Does not prove: elapsed time, PostgreSQL statement text (the recorder is dialect-agnostic
but the test only runs SQLite), the HTTP layer end to end (the async audit goroutine is
exercised through `LogAuthFailure` directly), concurrency, or any exploit.

## 9. Per-statement cost

Measurement test: `internal/timingcheck/login_statement_cost_test.go`
(`TestStmtCost_FailedLoginBookkeeping`). Build tag `timingcheck` **and** `TIMING_CHECK=1`;
without them it does not exist / skips, so no CI job runs it. It times, on SQLite in-memory
(production `sqlitedialect`) and, when `TIMING_PG_DSN` is set, on PostgreSQL (production schema
via `storage.MigrateExisting`, production pool size):

- the whole `VerifyPasswordCredentials` call for class A and class B, on a core with nothing
  between gorm and the driver (these carry the A-minus-B verdict);
- per phase of class A, from a second core whose connection pool is wrapped to timestamp each
  operation: user lookup, BEGIN, lock-read (`SELECT users`, `FOR UPDATE` on PostgreSQL),
  `UPDATE users` (4 columns), COMMIT, the BEGIN-to-COMMIT envelope, and the gaps between
  statements (scan, gorm callbacks, mutex; the gap before BEGIN contains the real-hash bcrypt
  compare). Class B: lookup and call total. Samples whose operation list differs from the
  shape pinned in section 2 are excluded and reported;
- the bcrypt compare alone at `MinCost` and at cost 12 (small sample count).

Arms are interleaved in one seeded random order, warm-up discarded. Per item: median, mean,
p90, p99. Per difference: mean and median A minus B with a 95% bootstrap CI, the harness's
Welch/Mann-Whitney verdict (`Classify`) and its detectable-effect floor (`Floor`). Controls in
the same run, both must pass or the test fails: **null** (A against a second arm of the same
class A, must not be `leak_detected`) and **positive** (A plus a planted busy-wait of
`TIMING_PLANT_US` microseconds, default 200, must be `leak_detected` with the mean difference
within 30% of the planted length).

Safety: the PostgreSQL leg refuses a `TIMING_PG_DSN` whose database name does not contain
`timing` or `test` (`TestStmtCost_DSNGuard`, runs under the tag without `TIMING_CHECK`, red/green
checked), creates a throwaway database `kxtiming_<pid>_<n>` through `pgdsn.IsolatedDatabase` and
drops it (`WITH (FORCE)`) on cleanup. There is no testcontainers/docker path; bring your own server.

Commands (run on an isolated, quiet host; `GOMAXPROCS=1` and a pinned CPU give the least noise):

```sh
# SQLite in memory
TIMING_CHECK=1 TIMING_N=2000 TIMING_SEED=20261218 TIMING_OUT=stmtcost-sqlite.json \
  GOMAXPROCS=1 go test -tags timingcheck -run TestStmtCost_FailedLoginBookkeeping -count=1 -timeout 60m ./internal/timingcheck/

# SQLite + PostgreSQL (database name in the DSN must contain "timing" or "test")
TIMING_CHECK=1 TIMING_N=2000 TIMING_SEED=20261218 TIMING_OUT=stmtcost-pg.json \
  TIMING_PG_DSN='postgres://USER:PASS@HOST:5432/keyorix_timing?sslmode=disable' \
  GOMAXPROCS=1 go test -tags timingcheck -run TestStmtCost_FailedLoginBookkeeping -count=1 -timeout 60m ./internal/timingcheck/
```

Other knobs: `TIMING_WARMUP` (200), `TIMING_BOOT` (2000), `TIMING_N_BCRYPT12` (30), `TIMING_PLANT_US`
(200). The JSON carries the environment (governor, load, timer cost), `server_version`,
`synchronous_commit`, `fsync` and `wal_level` for PostgreSQL.

Not measured by this test: HTTP/TLS/network position of a remote attacker, concurrency, a
production-sized users table, locked accounts, MFA/SSO users, the async audit write. A query
timing ends when the driver returns the result handle, not after the scan. The wrapper adds two
clock reads per operation, so attributed numbers are not used for the verdict. The PostgreSQL
figures describe the host and network path of that run only. The controls show the harness
finds a planted difference; they do not validate the per-statement attribution.

Results (**do not fill from memory; paste from the JSON of a run**):

| Item | SQLite in-memory median / mean / p90 / p99 (µs) | PostgreSQL median / mean / p90 / p99 (µs) |
|------|------|------|
| A: user lookup | not measured yet | not measured yet |
| A: BEGIN | not measured yet | not measured yet |
| A: lock-read | not measured yet | not measured yet |
| A: UPDATE (4 columns) | not measured yet | not measured yet |
| A: COMMIT | not measured yet | not measured yet |
| A: BEGIN-to-COMMIT envelope | not measured yet | not measured yet |
| B: user lookup | not measured yet | not measured yet |
| bcrypt compare, MinCost | not measured yet | n/a (backend independent) |
| bcrypt compare, cost 12 | not measured yet | n/a (backend independent) |
| whole call A | not measured yet | not measured yet |
| whole call B | not measured yet | not measured yet |
| whole call A minus B: mean diff (95% CI), median diff, floor | not measured yet | not measured yet |
| null control (A vs A): verdict | not measured yet | not measured yet |
| positive control (planted µs): verdict, measured diff | not measured yet | not measured yet |
