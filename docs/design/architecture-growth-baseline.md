# Architecture growth baseline

Measured 2026-10-27 on `origin/main` at `bf93a951c` (PR #3771), with
`scripts/ci/growth_measure.py`. This is the data the growth ceilings in
`scripts/ci/check-growth-guards.sh` were calibrated against; the ceilings were
chosen after this table existed, not before.

## Method

Scope: every package of the root Go module under `internal/` and `server/`
(108 packages, including `server`, the `package main` of `server/main.go`).
`cli/` and `operator/` are separate Go modules and are not measured.

| Column | How it is computed |
|---|---|
| files | non-test `.go` files in the package (`GoFiles` + `CgoFiles` of `go list -json ./...`) |
| LOC | physical lines in those files (generated files included) |
| dependents | packages of the root module that transitively import the package: for every package P, every module package in P's `Deps` (`go list -deps` of P) gets P as a dependent. Test-only imports are not followed, `go list` default |

Regenerate: `python3 scripts/ci/growth_measure.py --table files` (or `loc`,
`dependents`). Check against the ceilings: `make check-growth`.

## Which signal: files, not LOC

LOC is the weaker signal here because it counts generated code, which is not a
sign of design growth. `server/proto/pb` is 2 files and 17,361 lines (rank 2 by
LOC), `internal/faultstorage` is 3 files and 8,163 lines (rank 5): both are
generator output and would eat the headroom of a LOC ceiling or force a
generated-file exclusion list that itself decays. The file count does not move
when a generator runs, and it does rise when each new feature adds one more
file to a package that already has 100+. Both metrics agree on the same three
worst offenders (`internal/core`, `server/http/handlers`,
`internal/storage/store`), so nothing is lost by choosing files.

Dependents is the second ceiling because a package that many packages depend on
turns each change into a rebuild and retest of a large part of the tree and
into a review that has to consider every dependent.

## Findings

- Worst by files: `internal/core` 226 (68,522 LOC), then `server/http/handlers`
  130, `internal/storage/store` 96, `server` (main) 63, `internal/core/storage/storagetest`
  51, `internal/config` 50. Everything else is 47 files or fewer; 71 of 108
  packages have 3 files or fewer.
- Worst by dependents: `internal/core/ports` 38, `internal/secretenv` 37,
  `internal/securefiles` 34, `internal/envflag` 29, `internal/connect/connecttypes`
  28, `internal/storage/models` 28. These are small, deliberately central leaf
  packages (1 to 8 files). A high dependents count there is by design; the
  ceiling exists to stop the next one from becoming a hub by accident.
- Both big and central: `internal/config` (50 files, 26 dependents) and
  `internal/core/storage` (47 files, 21 dependents) are the only packages with
  both 40+ files and 20+ dependents. These are where a split pays the most.

## Ceilings chosen from this table

| Check | Today's max | Set by | Ceiling | Headroom |
|---|---:|---|---:|---:|
| files per package | 226 | `internal/core` | 260 | 34 files (1.15x) |
| dependents per package | 38 | `internal/core/ports` | 44 | 6 dependents (1.16x) |

Both ceilings sit just above today's worst package, so no existing package
violates them and nothing needs grandfathering. The consequence to know about:
a single global ceiling only constrains the package that sets it. `internal/core`
is held at 260 (raised on 2026-12-11, see below), but `server/http/handlers` (130 files) could still double and
`internal/storage/store` (96) could nearly triple before the guard speaks. A
per-package ratchet (each package capped at its own measured value plus
headroom, new packages at a small default) would close that. It was left
undecided here and is decided below (2026-12-27).

Raise a ceiling only in the PR that causes the growth, with the reason added to
this file. Prefer splitting the package. (Superseded 2026-12-27: the reason now goes
in the package's row of `scripts/ci/growth-ceilings.tsv`.)

## Ceilings raised 2026-12-11 (#5300)

The ceilings above were set on 2026-10-27 with 15% headroom and were exceeded
within six weeks: `scripts/ci/check-growth-guards.sh` was red on a clean
`origin/main` (`ed0d5f0ea`, measured 2026-12-11), failing five packages. It is a
Makefile target (`make check-growth`), not a CI job, so no merge was blocked, but
a guard that is always red guards nothing. This is the issue's acceptance route
2: raise each ceiling to the measured maximum plus small headroom, with the
per-package reason below. It is not a statement that the growth is good, and
splitting `internal/core` is a separate project that this change does not start.

| Check | Max measured 2026-12-11 | Set by | New ceiling | Headroom |
|---|---:|---|---:|---:|
| files per package | 277 | `internal/core` | 285 | 8 files (2.9%) |
| dependents per package | 55 | `internal/secretenv` | 58 | 3 dependents (5.5%) |

The headroom is deliberately small (the first calibration's 15% was used up in
six weeks): the next package to grow past it fails the check and has to say why
in its own PR. The module also grew from 108 to 152 packages under `internal/`
and `server/` since the baseline (+41%), which by itself lifts every dependents
count of a widely imported leaf.

Reasons per package (direct importers counted with `git grep` on non-test files,
baseline `bf93a951c` against `ed0d5f0ea`):

| Package | 2026-10-27 | 2026-12-11 | Reason |
|---|---:|---:|---|
| `internal/core` (files) | 226 | 277 | About 50 files were added to the package's top level and none were deleted. Audit-chain work is the largest block: sealing and accept-loss (`audit_seal*.go`), external anchors (`audit_anchor_*.go`), the legacy-hash path, the witness and the private-CA/ACME/server-TLS audit events. The rest are the MFA reset files, the dynamic-secrets transport/DSN files, the typed-error split (`errors_*.go`), the last-admin and named-lock fences and the session eviction/purge files. The package is still the one place where `KeyorixCore` methods live, so each such feature lands here. |
| `internal/secretenv` (dependents) | 37 | 55 | The `*_FILE`/secret-from-env convention is the single entry point for reading a configured secret, so every new component that takes a secret adds an importer: direct importing files went from 26 to 39 (new: `acmecert`, `bootchecks`, `cryptoinventory`, `integrity`, `privateca`, `servercert`, `tlsreload`, `cmd/keyorix-mcp`, the crypto-inventory handler, six `server/admin` files). It is a leaf (it imports no other module package), so the wider fan-in costs a rebuild but no cycle risk. |
| `internal/core/ports` (dependents) | 38 | 52 | Interfaces for the notary, delivery, rotation, dynamic-secrets and notification wiring live here. New importers are the audit-anchor code (`auditanchor`, three `core/audit_anchor_*.go`), the dynamic-secrets engines (`dynamic/contain.go`, `mongodb`, `mysql`, `postgres`, `redis`) and the notification-URL guards in `server/admin`: direct importing files went from 25 to 41. |
| `internal/core/dsn` (dependents) | not in the top six | 53 | A leaf imported by `internal/core/ports` itself, so it inherits every dependent of `ports` (52) plus the dynamic-secrets and admin-DSN handlers that import it directly. It has no growth of its own: its count follows `ports`. |
| `internal/securefiles` (dependents) | 34 | 48 | Imported by `config`, `crypto`, `encryption`, `encryptionops`, `keyfiles` and `startup`, which most of the tree depends on; direct importing files went from 24 to 27 (new: `recovery_sheet`, `boot_private_ca`, `encryption_clear_stale_salt`). The rest of the rise is the module growing, not new use of the package. |

Checked 2026-12-11: `scripts/ci/check-growth-guards.sh` exits 0 and
`--self-test` exits 0 at these ceilings (outputs are in the PR body).

## Per-package ratchet (decided 2026-12-27, CORE-ARCH-B2-1)

The 2026-12-11 raise (285 files, 58 dependents) was used up in 16 days: on
`origin/main` `1f3131613` `internal/core` had 299 files (+22) and `internal/secretenv`
60 dependents (+5), so `make check-growth` was red again. Two global raises in two
months failed for the same reason: one number can only constrain the package that sets
it, and every raise is a policy choice made after the fact. The recommendation above is
now decided: a ratchet.

- **One row per package** in `scripts/ci/growth-ceilings.tsv`: `package`, `max_files`,
  `max_dependents`, `reason`. Each package starts at its measured value on 2026-12-27
  plus headroom of 2 files (none for the 8 packages with 40 or more files, which are the
  ones the ratchet exists for) and 3 dependents. `internal/core` (files) and
  `internal/secretenv` (dependents) are at their measured value with no headroom and a
  row-level reason.
- **New packages** have no row and fall under the `*default` row (a small package that
  must say why it needs more).
- **Ceilings only go down unless a reason is recorded.** Raising a ceiling means editing
  that package's row, setting the number and replacing the reason text. A row's reason
  can never be empty (the script exits 2 on a malformed file), and
  `check-growth-guards.sh --ratchet [REF]` (default `origin/main`) fails a ceiling that is
  higher than at REF while its reason text is unchanged. Lowering a ceiling after a split
  is an edit of the number, nothing else.
- **Failure message** names the package, the measured value, the ceiling, the row it came
  from (or the default) and the edit that raises it.
- **Rows of removed packages** are reported as a `NOTE`, not a failure, so a deletion
  never fails an unrelated PR; delete the row.

Cost, known: the file is one shared table, so two PRs raising rows for different packages
touch neighbouring lines of the same file (git merges them unless the same row is
edited). A PR that adds a package under the default needs no edit. If conflicts become
frequent the table can become one file per package; not done now because the guard is
not yet in CI and there is no measured conflict.

Tool: `scripts/ci/check-growth-guards.sh` reads the file through
`scripts/ci/growth_measure.py`; `--self-test` covers green at the real values, red one
below the maximum for both metrics, red for a small package over its own row while larger
ones pass (what a global ceiling hid), the `*default` fallback, a row without a reason and
a file without a default row (exit 2, never green), and the ratchet.

## Append-only ledger check: threshold evidence

`scripts/ci/check-no-new-ledger.sh` warns (never fails) when a PR gains more
than 50 lines and removes none in an existing ledger-shaped file (`md tsv txt conf
json yaml yml csv toml`) that is not already handled by the auto-resolve list.
Data: `git log origin/main --first-parent -m --diff-filter=M --numstat` over
2026-09-27..2026-10-27, 984 merged PRs (git instead of `gh pr list` because a
squash/merge commit's numstat is the PR's diff and it has no 1000-row cap).

- The smallest append-only diff on a non-known file is 1 line (a README line, a
  Helm template line). Any threshold taken from "the smallest observed" would flag
  every PR, so it cannot be the threshold.
- Of the append-only modified files, 1179 of 1705 were Go source: code growth,
  not a ledger. Go and other code extensions are out of scope.
- Replayed with the script's exact rules, by threshold N: N=30 flags 37 PRs
  (3.8%), N=50 flags 16 (1.6%), N=100 flags 3 (0.3%). N=50 is the knee: about one
  warning every two days, few enough to be read.
- The better ledger signal is recurrence, not size. Files appended (no deletions)
  by 3+ PRs in the window: `docs/SELF_HOSTING.md` 15, `deploy/helm/keyorix/values.yaml`
  13, `docs/API_REFERENCE.md` 9, `docs/security/hardening-guide.md` 9,
  `docs/operations/metrics.md` 9, `.github/workflows/ci.yml` 9, `docs/README.md` 8.
  A per-diff check cannot see recurrence; a check over the last N merged PRs could
  (follow-up, not built here).

Warn-only because the shape is a heuristic: a legitimate one-off section in a
runbook looks identical to a new shared ledger. Once the warnings have been
observed to be mostly right it can be made fail-closed (one `exit` in the script).

## Full table (sorted by files, descending)

| package | files | LOC | dependents |
|---|---:|---:|---:|
| `internal/core` | 226 | 68522 | 14 |
| `server/http/handlers` | 130 | 22395 | 1 |
| `internal/storage/store` | 96 | 21458 | 8 |
| `server` | 63 | 5628 | 0 |
| `internal/core/storage/storagetest` | 51 | 4679 | 0 |
| `internal/config` | 50 | 7157 | 26 |
| `internal/core/storage` | 47 | 4429 | 21 |
| `internal/storage` | 36 | 6025 | 4 |
| `server/admin` | 32 | 8535 | 0 |
| `internal/encryption` | 28 | 5753 | 2 |
| `server/middleware` | 22 | 4461 | 4 |
| `server/grpc/services` | 17 | 4974 | 1 |
| `internal/auditverify` | 13 | 1918 | 4 |
| `internal/core/rules` | 12 | 938 | 23 |
| `internal/crypto` | 12 | 1709 | 6 |
| `internal/backupfmt` | 10 | 1879 | 1 |
| `internal/connect` | 10 | 1359 | 0 |
| `internal/dynamic` | 10 | 2016 | 2 |
| `internal/rotation` | 10 | 1389 | 0 |
| `server/grpc/interceptors` | 9 | 1239 | 2 |
| `internal/storage/models` | 8 | 2944 | 28 |
| `internal/encryptionops` | 7 | 2534 | 1 |
| `internal/k8ssync` | 7 | 2220 | 1 |
| `internal/notifychan` | 7 | 927 | 0 |
| `internal/storage/sqlitedialect` | 6 | 1254 | 8 |
| `server/http/handlers/contracttest` | 6 | 1054 | 0 |
| `server/http/handlers/httpx` | 6 | 526 | 3 |
| `internal/core/ports` | 5 | 685 | 38 |
| `internal/cryptoinventory` | 5 | 809 | 2 |
| `internal/solewriter` | 5 | 2085 | 3 |
| `internal/evidencesink` | 4 | 595 | 0 |
| `internal/keyfiles` | 4 | 1269 | 6 |
| `internal/logging` | 4 | 542 | 19 |
| `internal/oidcverify` | 4 | 592 | 15 |
| `internal/testutil/pgdsn` | 4 | 647 | 1 |
| `server/http` | 4 | 1699 | 0 |
| `server/http/handlers/reports` | 4 | 326 | 1 |
| `internal/audit/siem` | 3 | 801 | 0 |
| `internal/faultstorage` | 3 | 8163 | 0 |
| `internal/mcp` | 3 | 672 | 1 |
| `internal/netutil` | 3 | 631 | 22 |
| `internal/notary` | 3 | 480 | 5 |
| `internal/statemap` | 3 | 1161 | 1 |
| `internal/anomaly` | 2 | 426 | 15 |
| `internal/auditverify/anchorbundle` | 2 | 63 | 5 |
| `internal/besteffortguard` | 2 | 1105 | 0 |
| `internal/core/certparse` | 2 | 106 | 15 |
| `internal/core/dsn` | 2 | 487 | 15 |
| `internal/delivery` | 2 | 386 | 27 |
| `internal/encryption/aead` | 2 | 438 | 3 |
| `internal/fuzzutil` | 2 | 107 | 0 |
| `internal/guardrules` | 2 | 254 | 0 |
| `internal/hardening` | 2 | 84 | 0 |
| `internal/pqwrap` | 2 | 1107 | 0 |
| `internal/rotation/quote` | 2 | 138 | 1 |
| `internal/saml` | 2 | 571 | 0 |
| `internal/secretenv` | 2 | 473 | 37 |
| `internal/serverguard` | 2 | 914 | 1 |
| `internal/startup` | 2 | 626 | 2 |
| `internal/testutil/srcpath` | 2 | 308 | 4 |
| `internal/tlsmetrics` | 2 | 134 | 1 |
| `server/proto/pb` | 2 | 17361 | 3 |
| `internal/besteffort` | 1 | 111 | 15 |
| `internal/bundle` | 1 | 37 | 0 |
| `internal/clockcheck` | 1 | 74 | 1 |
| `internal/connect/connecttypes` | 1 | 24 | 28 |
| `internal/core/coretests` | 1 | 10 | 0 |
| `internal/core/guards` | 1 | 21 | 0 |
| `internal/crypto/awskms` | 1 | 174 | 3 |
| `internal/crypto/azurekms` | 1 | 308 | 3 |
| `internal/crypto/gcpkms` | 1 | 246 | 3 |
| `internal/csvsafe` | 1 | 38 | 15 |
| `internal/di` | 1 | 23 | 0 |
| `internal/dynamic/dynamictest` | 1 | 110 | 0 |
| `internal/envflag` | 1 | 35 | 29 |
| `internal/faultstorage/gen` | 1 | 518 | 0 |
| `internal/i18n` | 1 | 229 | 20 |
| `internal/identity` | 1 | 111 | 22 |
| `internal/libconformance` | 1 | 11 | 0 |
| `internal/license` | 1 | 33 | 2 |
| `internal/protectedmetrics` | 1 | 21 | 21 |
| `internal/ratelimitmetrics` | 1 | 41 | 8 |
| `internal/recoverykey` | 1 | 156 | 1 |
| `internal/restorejournal` | 1 | 262 | 2 |
| `internal/saml/samltest` | 1 | 187 | 0 |
| `internal/secrettemplate` | 1 | 277 | 16 |
| `internal/secrettemplate/yamlescape` | 1 | 45 | 0 |
| `internal/securefiles` | 1 | 604 | 34 |
| `internal/solewriter/swstate` | 1 | 47 | 12 |
| `internal/testhelper` | 1 | 441 | 0 |
| `internal/testutil/fuzzworld` | 1 | 174 | 0 |
| `internal/testutil/pgwirecount` | 1 | 244 | 0 |
| `internal/testutil/sqlitetest` | 1 | 127 | 0 |
| `internal/tlsreload` | 1 | 96 | 1 |
| `internal/utils/safeconv` | 1 | 30 | 5 |
| `internal/version` | 1 | 36 | 3 |
| `internal/webauthnrp` | 1 | 258 | 0 |
| `server/grpc` | 1 | 329 | 0 |
| `server/http/handlers/webauthnparse` | 1 | 24 | 0 |
| `server/tools` | 1 | 332 | 0 |
| `server/validation` | 1 | 543 | 2 |
| `server/webui` | 1 | 41 | 1 |
| `internal/docsdrift` | 0 | 0 | 0 |
| `internal/metricsdoc` | 0 | 0 | 0 |
| `internal/refusaldocs` | 0 | 0 | 0 |
| `internal/threatmodelcheck` | 0 | 0 | 0 |
| `server/faultops` | 0 | 0 | 0 |
| `server/httpguards` | 0 | 0 | 0 |
