- **INV-CORE-package-file-ceiling** No package under `internal/` or `server/` exceeds the file and
  transitive-dependent ceilings set in `scripts/ci/check-growth-guards.sh` (`MAX_FILES`, `MAX_DEPENDENTS`;
  that script is the single source of the numbers, they are not repeated here). The ceilings were last raised
  on 2026-12-11 (#5300); reasons in `docs/design/architecture-growth-baseline.md`. `internal/core` is the
  largest package by far, so it is the one the file ceiling is closest to; `scripts/ci/check-growth-guards.sh
  --print` lists today's measurement, worst first. A change that would add the file that crosses the ceiling splits instead: put the new code in a
  sub-package or a leaf with a narrow interface (like `internal/core/ports` and `internal/core/rules`), or raise the ceiling in `scripts/ci/check-growth-guards.sh` in the same PR
  with the reason added to `docs/design/architecture-growth-baseline.md`. Do not add a new shared
  append-only file: add per-item fragments and a build/reduce step, as `changelog.d` and
  `docs/security-closures.d` do.
  Why: nobody asks what a design costs in CI time and review at design time (the architecture-cost
  lesson behind this: AI does not feel the pain); the build has to. Numbers and method:
  `docs/design/architecture-growth-baseline.md`; rule: `docs/ARCHITECTURE.md`, "Growth ceilings".
  Guard: `scripts/ci/check-growth-guards.sh` (`make check-growth`; `--self-test` is red one below the
  real maximum and green at it), plus the warn-only `scripts/ci/check-no-new-ledger.sh`. Not covered:
  CI does not run it until the `ci.yml` line in the PR that added it is applied; a single global
  ceiling does not stop `server/http/handlers` or `internal/storage/store` growing to it.
