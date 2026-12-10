### Fixed
- **Release gates and guards fail closed.** `check-release-blockers.sh` now exits non-zero when the blocker label does not exist or the label query fails (#5317); `verify-release.sh --cosign-args` without a value is a usage error, exit 2, instead of an endless loop (#5327); `guard-meets-open-prs.sh` no longer dies on an unset `GOFLAGS` (#5326). Each has a self-test case.
- **`check-govulncheck.sh` reports its verdict on a long trace list.** It piped `awk` into `head -2` under `set -e` and `pipefail`, so a finding with many reachable traces killed the script with exit 141 (SIGPIPE) before it printed BLOCKING or ALLOWED; awk now prints the first trace itself. Self-test cases cover both outcomes.

### Testing
- **Growth-guard ceilings recalibrated** to the measured values plus 5%, one reason line each in `docs/design/architecture-growth-baseline.md` (#5300). The guard is not wired into CI by this change.
- **Guard-input row for the disaster-drill doc** (`docs/operator/drill-disaster.md`) so a change to it selects `drill_backend_switch_guard_test` (#5319).
- **oracle-health warns on a bare `--- FAIL` MARKERS entry**, which proves only that the run failed (TRIAGE-3 T03).
- **mp1 e2e harness REST calls use a client with a timeout** and a test shows a dead worker becomes an error (#5302).
- **SMT spike tests green again**: four stale verdicts re-derived from solver output, plus grant-carrying synthetic models so `mutation_check.py` kills 8/8 (#5329).
