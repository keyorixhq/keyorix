# Timing-leak measurement (dudect-style)

An opt-in measurement of whether the time Keyorix spends on a secret comparison or a
pre-authentication lookup depends on the secret or on whether an identity exists. It
lives in `internal/timingcheck`. It is not run by `go test ./...`, not by CI, and not
by any workflow; both the build tag `timingcheck` **and** `TIMING_CHECK=1` are needed.

It complements `scripts/timing-constant-time` (K12), which measures the leaf
primitives (`subtle.ConstantTimeCompare` and friends) in isolation. This tool measures
the real functions and the real HTTP request path.

## What is measured

Every target has two input classes. The harness draws a random schedule with exactly
N samples of each class, so the classes are interleaved in random order and slow drift
(frequency, thermal, neighbours) hits both alike. Each operation is timed with the
monotonic clock; input construction is outside the clock.

Statistics per target (all in the JSON):

- Welch t and Mann-Whitney z (tie-corrected) after cropping everything above the
  100, 99.9, 99, 95 and 90th percentile of the combined sample (interrupt and
  preemption tails carry no information about the code). The crop with the largest
  |t| drives the verdict.
- The effect in ns (class A minus class B), its 95% confidence half-width, a
  per-class percentile table, and the **detectable effect**: the smallest constant
  shift the verdict rule would flag with 80% power, `(4.5 + 0.84) * SE` on the whole
  sample (the rule fires at |t| >= 4.5, not at the 1.96 of a plain 5% test), and never
  below the observed |effect| plus its 95% CI. A smaller best-case figure at the best
  trimmed crop is reported next to it; it only holds if trimming does not cut the leak.
- Verdict: `leak_detected` when |t| >= 10 **and** |z| >= 4.5 with the same sign;
  `inconclusive` when |t| or |z| >= 4.5 only; else `no_leak_detected`.

### Controls (a verdict is printed only if they pass)

- **NULL control.** Two classes of identical input. It must not flag. Each real target
  also gets its own split-null: its class A samples shuffled and halved.
- **POSITIVE control.** A deliberately early-exit comparison planted in the test
  package (`plantedEqual`, no production caller) and, for HTTP, a busy-wait inside the
  timed region of one class. It must flag.
- Controls of a surface run before and after its targets. If any control fails or is
  invalid, every target verdict becomes `refused_controls_failed` (the raw verdict is
  kept in `raw_verdict` for debugging). A target whose status codes differ from the
  expected one in more than 0.1% of a class is `invalid_outcome_mismatch`: a 429 from
  a rate limiter would otherwise be measured as a leak.

## Targets and code paths

Unauthenticated and low-privilege paths first. "Hashed" means the secret is SHA-256
hashed before an indexed lookup or comparison, so the attacker cannot steer a byte
prefix; the useful classes there are "near-match vs random" and "exists vs missing".

| Target | Class A / class B | Code |
|---|---|---|
| `http/login-existence` | existing user, wrong password / missing user | `internal/core/auth.go:49` (dummy bcrypt at `:54`, real compare at `:86`), `internal/storage/store/local_users.go:191` |
| `http/bearer-session` | real session head + random tail / random token | `server/middleware/auth.go:480`, `internal/core/auth.go:983` (`:1151` compares hashes) |
| `http/bearer-pat` | real PAT head + random tail / random `kx_pat_` token | `server/middleware/auth.go:430`, `internal/core/pat.go:326`, `internal/storage/store/local_auth.go:366` |
| `inproc/core.VerifyPasswordCredentials` | same classes as login, without HTTP | `internal/core/auth.go:49-137` |
| `inproc/recoverykey.Verify` | correct key / one fixed wrong key | `internal/recoverykey/recoverykey.go:136,141` |
| `inproc/backupfmt.VerifyManifestSignature` | signature wrong in last char / wrong in first char | `internal/backupfmt/manifest_sign.go:61,73` |

Paths read and **not** targeted (reason): machine-token lookup `internal/core/machine_token.go:608`
(hashed, same shape as the PAT path); CSRF session-bound token MAC `server/middleware/csrfguard/keyring.go:164`,
SCIM bearer `server/middleware/scim.go:28`, `internal/core/rules/scim_token.go:95`, bootstrap
token `internal/core/auth_bootstrap.go:271`, MFA code `internal/core/mfa.go:1033`, recovery
ceremony `server/admin/recovery_key_ceremony.go:544`, metrics bearer `server/http/router.go:1660`
(all `subtle.ConstantTimeCompare`; add a target if one must be proven, the `inprocControls`
pattern in `targets_inproc_test.go` is the template).

Authentication state that is NOT compared byte-wise anywhere on these paths: no raw `==` on
a secret was found; `internal/core/auth.go:1151` is a plain `!=` of two SHA-256 digests, which
is not steerable.

## Server requirements

A verdict is only as good as the machine. Use a dedicated, otherwise idle bare-metal
host (no VM, no containers, nothing else scheduled):

- `cpupower frequency-set -g performance` on the measured cores; check
  `/sys/devices/system/cpu/cpu*/cpufreq/scaling_governor`.
- Turbo off (`echo 1 > /sys/devices/system/cpu/intel_pstate/no_turbo`, or the
  vendor knob) so the clock does not move between samples.
- SMT off (`echo off > /sys/devices/system/cpu/smt/control`) or pin to one thread of
  each physical core and leave the sibling idle.
- Pin: `taskset -c <cpu>` for in-process runs; `GOMAXPROCS=1`. For HTTP the router and
  the client share the process, so use two physical cores: `taskset -c <a>,<b>` and
  `GOMAXPROCS=2`. Isolate the cores (`isolcpus=`, `nohz_full=`, `rcu_nocbs=`) if the
  host allows a reboot.
- One fixed Go toolchain for the whole campaign (`go version` goes into the JSON).
  Build once and run the test binary, so the compiler and the module cache are not
  in play.
- Nothing else running: stop cron/timers, monitoring agents and updates for the
  duration. The tool warns (and writes `environment.warnings`) about a non-performance
  governor, a hypervisor flag, GOMAXPROCS > 1 and a non-trivial load average; treat any
  warning as a reason to fix the setup before trusting a result.

## Running

Build (any machine with the repo), then copy the binary to the measurement host:

```
GOFLAGS= go test -c -tags timingcheck -o timingcheck.test ./internal/timingcheck
```

In-process targets and the controls (1,000,000 samples per class by default):

```
TIMING_CHECK=1 GOMAXPROCS=1 TIMING_TARGETS='^inproc/' TIMING_OUT=inproc.json \
  taskset -c 3 ./timingcheck.test -test.run TestTimingCheck -test.timeout 0 -test.v
```

HTTP targets (200,000 samples per class by default):

```
TIMING_CHECK=1 GOMAXPROCS=2 TIMING_TARGETS='^http/' TIMING_OUT=http.json \
  taskset -c 2,3 ./timingcheck.test -test.run TestTimingCheck -test.timeout 0 -test.v
```

Parameters (environment): `TIMING_N_INPROC`, `TIMING_N_HTTP`, `TIMING_N_PASSWORD`
(the bcrypt target, 20,000 by default; bcrypt runs at MinCost, see below),
`TIMING_TARGETS` (regexp over target names), `TIMING_OUT`, `TIMING_WARMUP`,
`TIMING_SEED` (fixes the schedule; default random and recorded as `schedule_seed`).

Run each command at least three times with different seeds and compare. A real leak
reproduces in sign and size; a flag that moves is machine noise or a harness
artefact.

## Reading the JSON

Per target in `targets[]`: `verdict`, `claim` (the sentence to quote),
`detectable_effect_ns`, `analysis.max_crop` (t, z, effect, CI), `analysis.quantiles`
(is the difference a constant shift or confined to a tail?), `split_null_pass`,
`outcomes_a`/`outcomes_b` (HTTP status mix), `notes`. `controls[]` holds every control
run; `controls_ok` and `control_failures` say whether verdicts were released.
`environment` records the Go version, CPU, governor, SMT, hypervisor flag, load and the
measured timer cost.

What a finding means: `leak_detected` at a stable positive effect says class A takes
longer than class B by `effect_ns` on this machine, on this path, locally. It is a lead,
not yet an exploit: ask whether an attacker can choose the classes, and whether the
effect is above what they can resolve through their own network (see Limits). A
negative result is **"no constant shift above X ns with N samples per class on this
machine"**, never "constant time".

## Limits

- The detection floor is the machine's: it is reported per target
  (`detectable_effect_ns`) and must be quoted with every negative result.
- It assumes independent samples, which loopback timing only approximates. The
  statistics also see a leak that shifts the whole distribution; a leak that only
  affects a rare path shows in the upper quantiles, with much less power;
  `detectable_effect_best_crop_ns` is a best case for noise made of rare tail spikes.
- The HTTP positive control (a 50 microsecond busy-wait) only proves sensitivity to
  about that size. Each target's `detectable_effect_ns` is the honest figure for the
  effects of interest, which are far smaller.
- Loopback is not the network. A remote attacker sees the effect plus jitter that is
  orders of magnitude larger, and averages over many requests; remote measurement is a
  different, noisier attack model and these results do not transfer to it either way.
  The auth rate limits (invalid-token burst, login budget) bound how many samples such an
  attacker gets at all.
- Fixed-vs-random classes can create **artefacts**: a class that repeats one input is
  served from caches and from the negative token cache and looks "faster" than random
  input. Class design here avoids it (A never repeats a token; the recovery-key target
  compares fixed-vs-fixed); keep that when adding targets, and check any new flag with
  a split-null before believing it.
- The HTTP targets trust `127.0.0.1` as a proxy and rotate `X-Forwarded-For` so the
  per-IP rate limits never shape one class. The header parsing is in both classes' path.
- The login-existence targets run with per-account lockout enabled and an unreachable
  `MaxAttempts` (production enables lockout by default), so a wrong password for an
  existing user runs the failed-attempt counting write transaction, as it does on a
  server, and never trips the lock. Without it class A would skip that write and the
  target would measure a configuration no server runs.
- The bcrypt targets run at `bcrypt.MinCost`; the equal-work property (dummy hash at the
  same cost) does not depend on the cost, but absolute timings do.
- The SQLite used by the HTTP and password targets is in-memory: storage latency on a
  deployment (PostgreSQL) is a different noise environment.

## Shared VMware VM: coarse second opinion only

The same binary can be run on a shared provider VM, but only as a second opinion:

- Expect a much higher noise floor and non-stationary neighbours; pinning inside the guest
  does not pin on the host.
- Report the noise floor next to every verdict: the `detectable_effect_ns` of the target
  **and** of the controls, plus `environment.hypervisor_flag` and
  `environment.timer_cost_ns`.
- If the NULL control or the POSITIVE control fails there (it will refuse verdicts), that is
  the result: the VM cannot answer the question. Do not lower the thresholds.
- A `leak_detected` that reproduces across seeds on the VM and on bare metal is
  meaningful; a `no_leak_detected` from the VM says nothing the bare-metal run does not.

## Adding a target

Add it to the tagged files only. Implement `Instance` (`Prepare` builds the input
outside the clock, `Do` is the operation and returns an outcome code), set
`CheckOutcome` with the expected codes, give it a `Code` list with file:line, and register
it in `TestTimingCheck`. The statistics and controls are covered by deterministic unit
tests (`go test ./internal/timingcheck`, no clock).
