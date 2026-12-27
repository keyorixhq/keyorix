- **INV-CORE-package-file-ceiling** No package under `internal/` or `server/` exceeds the file and
  transitive-dependent ceiling of its own row in `scripts/ci/growth-ceilings.tsv` (a package without a row gets
  the `*default` row; that file is the single source of the numbers, they are not repeated here). Ceilings only go
  down unless the row's reason is replaced (per-package ratchet, decided 2026-12-27); history and reasons in
  `docs/design/architecture-growth-baseline.md`. `internal/core` is the
  largest package by far, so it is the one the file ceiling is closest to; `scripts/ci/check-growth-guards.sh
  --print` lists today's measurement, worst first. A change that would add the file that crosses the ceiling splits instead: put the new code in a
  sub-package or a leaf with a narrow interface (like `internal/core/ports` and `internal/core/rules`), or raise the package's row in `scripts/ci/growth-ceilings.tsv` in the same PR
  with a new reason. Do not add a new shared
  append-only file: add per-item fragments and a build/reduce step, as `changelog.d` and
  `docs/security-closures.d` do.
  Why: nobody asks what a design costs in CI time and review at design time (the architecture-cost
  lesson behind this: AI does not feel the pain); the build has to. Numbers and method:
  `docs/design/architecture-growth-baseline.md`; rule: `docs/ARCHITECTURE.md`, "Growth ceilings".
  Guard: `scripts/ci/check-growth-guards.sh` (`make check-growth`; `--self-test` is red one below the
  real maximum and for a small package over its own row, green at the real values; `--ratchet` fails a raise without a new reason), plus the warn-only `scripts/ci/check-no-new-ledger.sh`. Not covered:
  CI does not run it until the `ci.yml` step is applied (so a red main is not yet caught at the PR); `--ratchet`
  compares with a base ref, so it only works where that ref is fetched.
